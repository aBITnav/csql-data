package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/aifix"
	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/cloudcp"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/drdrill"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/fuzzer"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/subset"
	"gopkg.in/yaml.v3"
)

// Spec is a declarative YAML/JSON workflow DAG orchestrated by `csql-data pipeline`.
type Spec struct {
	Name             string            `yaml:"name" json:"name"`
	Version          string            `yaml:"version,omitempty" json:"version,omitempty"`
	RollbackSource   string            `yaml:"rollback_source,omitempty" json:"rollbackSource,omitempty"`
	RollbackStoreDir string            `yaml:"rollback_store_dir,omitempty" json:"rollbackStoreDir,omitempty"`
	RollbackSnapshot string            `yaml:"rollback_snapshot,omitempty" json:"rollbackSnapshot,omitempty"`
	Vars             map[string]string `yaml:"vars,omitempty" json:"vars,omitempty"`
	Steps            []Step            `yaml:"steps" json:"steps"`
}

// Step defines one node in the pipeline DAG.
type Step struct {
	ID              string         `yaml:"id" json:"id"`
	Action          string         `yaml:"action" json:"action"`
	Needs           []string       `yaml:"needs,omitempty" json:"needs,omitempty"`
	ContinueOnError bool           `yaml:"continue_on_error,omitempty" json:"continueOnError,omitempty"`
	Params          map[string]any `yaml:"params,omitempty" json:"params,omitempty"`
}

// PlanStep describes a resolved topological execution step for `pipeline plan`.
type PlanStep struct {
	Order  int      `json:"order"`
	ID     string   `json:"id"`
	Action string   `json:"action"`
	Needs  []string `json:"needs,omitempty"`
}

// Plan represents a validated topological execution order.
type Plan struct {
	Name             string     `json:"name"`
	Valid            bool       `json:"valid"`
	RollbackSnapshot string     `json:"rollbackSnapshot,omitempty"`
	Steps            []PlanStep `json:"steps"`
}

// StepResult captures the outcome of a single executed or resumed step.
type StepResult struct {
	ID          string  `json:"id"`
	Action      string  `json:"action"`
	Status      string  `json:"status"` // PASS, SKIPPED_RESUMED, FAILED
	DurationSec float64 `json:"durationSeconds"`
	Summary     string  `json:"summary,omitempty"`
	Output      any     `json:"output,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// RunOptions configures `pipeline.Run`.
type RunOptions struct {
	CheckpointFile string
	Resume         bool
	DryRun         bool
}

// Report aggregates pipeline execution status, step results, and automatic rollback state.
type Report struct {
	Name               string       `json:"name"`
	Status             string       `json:"status"` // PASS, FAILED, DRY_RUN
	StepsTotal         int          `json:"stepsTotal"`
	StepsPassed        int          `json:"stepsPassed"`
	StepsResumed       int          `json:"stepsResumed"`
	StepsFailed        int          `json:"stepsFailed"`
	RollbackTriggered  bool         `json:"rollbackTriggered"`
	RollbackSucceeded  bool         `json:"rollbackSucceeded,omitempty"`
	RollbackError      string       `json:"rollbackError,omitempty"`
	CheckpointFile     string       `json:"checkpointFile,omitempty"`
	DurationSec        float64      `json:"durationSeconds"`
	Results            []StepResult `json:"results"`
	MarkdownSummary    string       `json:"markdownSummary"`
}

var supportedActions = map[string]bool{
	"sandbox_snapshot": true,
	"sandbox_restore":  true,
	"preflight":        true,
	"pii_scan":         true,
	"subset":           true,
	"eval_migration":   true,
	"ai_fix":           true,
	"fuzz":             true,
	"dr_drill":         true,
	"cloud_doctor":     true,
	"scan_app":         true,
	"impact_sim":       true,
	"cp":               true,
	"sql_exec":         true,
}

// LoadSpecFile parses a declarative pipeline spec from YAML or JSON.
func LoadSpecFile(path string) (Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Spec{}, fmt.Errorf("reading pipeline spec %q: %w", path, err)
	}
	return ParseSpec(raw)
}

// ParseSpec unmarshals YAML or JSON into a pipeline Spec and expands ${var} placeholders.
func ParseSpec(raw []byte) (Spec, error) {
	var spec Spec
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, &spec); err != nil {
			return Spec{}, fmt.Errorf("parsing JSON pipeline spec: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return Spec{}, fmt.Errorf("parsing YAML pipeline spec: %w", err)
		}
	}
	if spec.Name == "" {
		spec.Name = "unnamed-pipeline"
	}
	if len(spec.Vars) > 0 {
		spec.RollbackSource = expandVars(spec.RollbackSource, spec.Vars)
		spec.RollbackStoreDir = expandVars(spec.RollbackStoreDir, spec.Vars)
		spec.RollbackSnapshot = expandVars(spec.RollbackSnapshot, spec.Vars)
		for i := range spec.Steps {
			for k, v := range spec.Steps[i].Params {
				if sv, ok := v.(string); ok {
					spec.Steps[i].Params[k] = expandVars(sv, spec.Vars)
				}
			}
		}
	}
	return spec, nil
}

func expandVars(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, "${"+k+"}", v)
	}
	return s
}

// BuildPlan validates actions, dependency references, and resolves topological DAG order using Kahn's algorithm.
func BuildPlan(spec Spec) (Plan, []Step, error) {
	if len(spec.Steps) == 0 {
		return Plan{}, nil, fmt.Errorf("pipeline %q has zero steps", spec.Name)
	}

	byID := make(map[string]Step, len(spec.Steps))
	inDeg := make(map[string]int, len(spec.Steps))
	children := make(map[string][]string, len(spec.Steps))
	orderHint := make(map[string]int, len(spec.Steps))

	for i, s := range spec.Steps {
		if strings.TrimSpace(s.ID) == "" {
			return Plan{}, nil, fmt.Errorf("step #%d is missing an id", i+1)
		}
		if _, dup := byID[s.ID]; dup {
			return Plan{}, nil, fmt.Errorf("duplicate step id %q", s.ID)
		}
		if !supportedActions[s.Action] {
			return Plan{}, nil, fmt.Errorf("step %q uses unsupported action %q", s.ID, s.Action)
		}
		byID[s.ID] = s
		inDeg[s.ID] = 0
		orderHint[s.ID] = i
	}

	for _, s := range spec.Steps {
		for _, dep := range s.Needs {
			if _, ok := byID[dep]; !ok {
				return Plan{}, nil, fmt.Errorf("step %q depends on unknown step %q", s.ID, dep)
			}
			children[dep] = append(children[dep], s.ID)
			inDeg[s.ID]++
		}
	}

	var queue []string
	for _, s := range spec.Steps {
		if inDeg[s.ID] == 0 {
			queue = append(queue, s.ID)
		}
	}

	var ordered []Step
	for len(queue) > 0 {
		// Deterministic tie-breaking by declaration order
		sort.Slice(queue, func(i, j int) bool { return orderHint[queue[i]] < orderHint[queue[j]] })
		cur := queue[0]
		queue = queue[1:]
		ordered = append(ordered, byID[cur])
		for _, ch := range children[cur] {
			inDeg[ch]--
			if inDeg[ch] == 0 {
				queue = append(queue, ch)
			}
		}
	}

	if len(ordered) != len(spec.Steps) {
		return Plan{}, nil, fmt.Errorf("pipeline %q contains a dependency cycle", spec.Name)
	}

	plan := Plan{
		Name:             spec.Name,
		Valid:            true,
		RollbackSnapshot: spec.RollbackSnapshot,
		Steps:            make([]PlanStep, len(ordered)),
	}
	for i, s := range ordered {
		plan.Steps[i] = PlanStep{
			Order:  i + 1,
			ID:     s.ID,
			Action: s.Action,
			Needs:  s.Needs,
		}
	}
	return plan, ordered, nil
}

type checkpointState struct {
	PipelineName string            `json:"pipelineName"`
	Completed    map[string]string `json:"completed"` // stepID -> summary
	UpdatedAt    string            `json:"updatedAt"`
}

func loadCheckpoint(path string) checkpointState {
	st := checkpointState{Completed: map[string]string{}}
	if path == "" {
		return st
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	if st.Completed == nil {
		st.Completed = map[string]string{}
	}
	return st
}

func saveCheckpoint(path string, st checkpointState) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return err
	}
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

// Run executes a validated pipeline DAG with durable resume checkpoints and automatic sandbox rollback on failure.
func Run(ctx context.Context, spec Spec, opts RunOptions) (Report, error) {
	start := time.Now()
	plan, ordered, err := BuildPlan(spec)
	if err != nil {
		return Report{}, err
	}

	rep := Report{
		Name:           spec.Name,
		Status:         "PASS",
		StepsTotal:     len(ordered),
		CheckpointFile: opts.CheckpointFile,
	}

	if opts.DryRun {
		rep.Status = "DRY_RUN"
		for _, ps := range plan.Steps {
			rep.Results = append(rep.Results, StepResult{
				ID:      ps.ID,
				Action:  ps.Action,
				Status:  "PLANNED",
				Summary: fmt.Sprintf("order=%d needs=%v", ps.Order, ps.Needs),
			})
		}
		rep.DurationSec = round3(time.Since(start).Seconds())
		rep.MarkdownSummary = RenderMarkdown(rep)
		return rep, nil
	}

	ckpt := checkpointState{PipelineName: spec.Name, Completed: map[string]string{}}
	if opts.Resume && opts.CheckpointFile != "" {
		ckpt = loadCheckpoint(opts.CheckpointFile)
	}

	failed := false
	for _, step := range ordered {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}

		if opts.Resume {
			if prevSummary, done := ckpt.Completed[step.ID]; done {
				rep.StepsResumed++
				rep.Results = append(rep.Results, StepResult{
					ID:      step.ID,
					Action:  step.Action,
					Status:  "SKIPPED_RESUMED",
					Summary: prevSummary,
				})
				continue
			}
		}

		stepStart := time.Now()
		summary, out, sErr := executeStep(ctx, step)
		dur := round3(time.Since(stepStart).Seconds())

		if sErr != nil {
			rep.StepsFailed++
			rep.Results = append(rep.Results, StepResult{
				ID:          step.ID,
				Action:      step.Action,
				Status:      "FAILED",
				DurationSec: dur,
				Error:       sErr.Error(),
			})
			if !step.ContinueOnError {
				failed = true
				rep.Status = "FAILED"
				break
			}
			continue
		}

		rep.StepsPassed++
		rep.Results = append(rep.Results, StepResult{
			ID:          step.ID,
			Action:      step.Action,
			Status:      "PASS",
			DurationSec: dur,
			Summary:     summary,
			Output:      out,
		})
		ckpt.Completed[step.ID] = summary
		_ = saveCheckpoint(opts.CheckpointFile, ckpt)
	}

	if failed && spec.RollbackSnapshot != "" && spec.RollbackSource != "" {
		rep.RollbackTriggered = true
		storeDir := spec.RollbackStoreDir
		if storeDir == "" {
			storeDir = ".csql-sandboxes"
		}
		if h, oErr := conn.Open(ctx, spec.RollbackSource, "", 4); oErr != nil {
			rep.RollbackError = oErr.Error()
		} else {
			_, rErr := sandbox.Restore(ctx, h.DB, h.Target.Engine, storeDir, spec.RollbackSnapshot, "")
			_ = h.Close()
			if rErr != nil {
				rep.RollbackError = rErr.Error()
			} else {
				rep.RollbackSucceeded = true
			}
		}
	}

	rep.DurationSec = round3(time.Since(start).Seconds())
	rep.MarkdownSummary = RenderMarkdown(rep)
	return rep, nil
}

func executeStep(ctx context.Context, step Step) (string, any, error) {
	p := step.Params
	switch step.Action {
	case "sandbox_snapshot":
		src := strParam(p, "source", "")
		name := strParam(p, "name", step.ID)
		dir := strParam(p, "store_dir", ".csql-sandboxes")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		meta, err := sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			SQLiteFile: h.Target.Raw, StoreDir: dir, Name: name,
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("snapshot=%s tables=%d rows=%d", meta.Name, meta.TotalTables, meta.TotalRows), meta, nil

	case "sandbox_restore":
		src := strParam(p, "source", "")
		name := strParam(p, "name", "")
		dir := strParam(p, "store_dir", ".csql-sandboxes")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		res, err := sandbox.Restore(ctx, h.DB, h.Target.Engine, dir, name, "")
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("restored=%s rows=%d", res.SnapshotName, res.RestoredRows), res, nil

	case "preflight":
		src := strParam(p, "source", "")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		rep, err := preflight.Run(ctx, preflight.Options{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			SampleRows: intParam(p, "sample_rows", 500), TargetDialect: convert.DialectPostgres,
		})
		if err != nil {
			return "", nil, err
		}
		if boolParam(p, "fail_on_blockers", false) && rep.Blockers > 0 {
			return "", rep, fmt.Errorf("preflight detected %d blocker(s)", rep.Blockers)
		}
		return fmt.Sprintf("score=%d/100 blockers=%d warnings=%d", rep.ReadinessScore, rep.Blockers, rep.Warnings), rep, nil

	case "pii_scan":
		src := strParam(p, "source", "")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		rep, err := pii.Scan(ctx, pii.ScanOptions{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			SampleRows: intParam(p, "sample_rows", 500),
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("tables=%d findings=%d jsonb=%d", rep.TablesScanned, rep.FindingsCount, rep.JSONBFindings), rep, nil

	case "subset":
		src := strParam(p, "source", "")
		outURI := strParam(p, "out", "")
		endpoint := strParam(p, "endpoint", "")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		st, err := storage.Open(ctx, outURI, endpoint)
		if err != nil {
			return "", nil, err
		}
		defer st.Close()
		rep, err := subset.Run(ctx, subset.Options{
			SourceDB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			Store: st, Percent: floatParam(p, "percent", 25),
			MaskPII: boolParam(p, "mask_pii", true), Sanitize: boolParam(p, "sanitize", true),
			Salt: strParam(p, "salt", ""),
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("tables=%d rows=%d piiMasked=%d", rep.TotalTables, rep.TotalRows, rep.PIICellsMasked), rep, nil

	case "eval_migration":
		src := strParam(p, "source", "")
		upSQL := strParam(p, "up_sql", "")
		downSQL := strParam(p, "down_sql", "")
		if upFile := strParam(p, "up_file", ""); upFile != "" {
			var err error
			upSQL, err = evalmig.LoadSQLFile(upFile)
			if err != nil {
				return "", nil, err
			}
		}
		if downFile := strParam(p, "down_file", ""); downFile != "" {
			var err error
			downSQL, err = evalmig.LoadSQLFile(downFile)
			if err != nil {
				return "", nil, err
			}
		}
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		rep, err := evalmig.Run(ctx, evalmig.Options{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			UpSQL: upSQL, DownSQL: downSQL, FailOnLocks: boolParam(p, "fail_on_locks", true),
		})
		if err != nil {
			return "", nil, err
		}
		if !rep.Passed {
			return "", rep, fmt.Errorf("eval_migration failed: %v", rep.Errors)
		}
		return fmt.Sprintf("passed=%v reversible=%v", rep.Passed, rep.Reversible), rep, nil

	case "ai_fix":
		src := strParam(p, "source", "")
		h, err := conn.Open(ctx, src, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		rep, err := aifix.Run(ctx, aifix.Options{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			UpSQL: strParam(p, "up_sql", ""), DownSQL: strParam(p, "down_sql", ""),
			FailOnLocks: boolParam(p, "fail_on_locks", true),
			MaxAttempts: intParam(p, "max_attempts", 3),
			Fixer:       aifix.HeuristicFixer{},
		})
		if err != nil {
			return "", nil, err
		}
		if !rep.Verified {
			return "", rep, fmt.Errorf("ai_fix could not verify migration within %d attempts", rep.AttemptsUsed)
		}
		return fmt.Sprintf("verified=%v attempts=%d", rep.Verified, rep.AttemptsUsed), rep, nil

	case "fuzz":
		tgt := strParam(p, "target", "")
		h, err := conn.Open(ctx, tgt, "", 4)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		rep, err := fuzzer.Run(ctx, fuzzer.Options{
			DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database,
			RowsPerTable: intParam(p, "rows", 15), Seed: int64(intParam(p, "seed", 2026)),
			StartID: int64(intParam(p, "start_id", 100000)),
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("tables=%d rows=%d", rep.TablesFuzzed, rep.RowsInserted), rep, nil

	case "dr_drill":
		cert, err := drdrill.Run(ctx, drdrill.Options{
			ArchiveURI:  strParam(p, "archive", ""),
			GCSEndpoint: strParam(p, "endpoint", ""),
			RTOSLASec:   floatParam(p, "rto_sla_sec", 300),
			RPOSLAMin:   floatParam(p, "rpo_sla_min", 1440),
			OutDir:      strParam(p, "out_dir", ""),
			Environment: strParam(p, "env", "pipeline-dr"),
		})
		if err != nil {
			return "", nil, err
		}
		if cert.Status != "PASS" {
			return "", cert, fmt.Errorf("dr_drill failed (status=%s)", cert.Status)
		}
		return fmt.Sprintf("status=%s rto=%.3fs rows=%d", cert.Status, cert.ActualRTOSec, cert.RowsRestored), cert, nil

	case "cloud_doctor":
		rep, err := gcpops.RunDoctor(strParam(p, "dir", "."))
		if err != nil {
			return "", nil, err
		}
		if boolParam(p, "fail_on_critical", false) && rep.CriticalCount > 0 {
			return "", rep, fmt.Errorf("cloud_doctor found %d CRITICAL findings", rep.CriticalCount)
		}
		return fmt.Sprintf("posture=%d/100 critical=%d high=%d", rep.PostureScore, rep.CriticalCount, rep.HighCount), rep, nil

	case "scan_app":
		rep, err := appscan.ScanDir(strParam(p, "dir", "."), boolParam(p, "emit_patch", false))
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("files=%d findings=%d high=%d", rep.FilesScanned, rep.FindingsCount, rep.HighCount), rep, nil

	case "impact_sim":
		rep := impact.Simulate(impact.Input{
			Rows:              int64(intParam(p, "rows", 10_000_000)),
			AvgRowBytes:       intParam(p, "avg_row_bytes", 512),
			IndexCount:        intParam(p, "indexes", 4),
			BulkLoadMode:      strParam(p, "mode", "copy_logged"),
			DurationMinutes:   floatParam(p, "duration_minutes", 60),
			PITRRetentionDays: intParam(p, "pitr_days", 7),
		})
		return fmt.Sprintf("disk=%.2fGB wal=%.2fGB risk=%s", rep.TotalDiskFootprintGB, rep.WALGeneratedGB, rep.XIDWraparoundRisk), rep, nil

	case "cp":
		rep, err := cloudcp.Copy(ctx, cloudcp.Options{
			FromURI:      strParam(p, "from", ""),
			ToURI:        strParam(p, "to", ""),
			FromEndpoint: strParam(p, "from_endpoint", ""),
			ToEndpoint:   strParam(p, "to_endpoint", ""),
			MaskPII:      boolParam(p, "mask_pii", false),
			Sanitize:     boolParam(p, "sanitize", false),
			ToParquet:    boolParam(p, "to_parquet", false),
			Salt:         strParam(p, "salt", ""),
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("objects=%d bytes=%d verified=%v", rep.ObjectsCopied, rep.TotalBytesWritten, rep.Verified), rep, nil

	case "sql_exec":
		src := strParam(p, "source", "")
		stmt := strParam(p, "sql", "")
		if stmt == "" {
			return "", nil, fmt.Errorf("sql_exec requires params.sql")
		}
		h, err := conn.Open(ctx, src, "", 2)
		if err != nil {
			return "", nil, err
		}
		defer h.Close()
		if _, err := h.DB.ExecContext(ctx, stmt); err != nil {
			return "", nil, err
		}
		return "executed SQL statement", map[string]any{"ok": true}, nil
	}
	return "", nil, fmt.Errorf("unsupported action %q", step.Action)
}

// RenderMarkdown produces a concise Markdown summary suitable for GitHub PR comments or CI logs.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## csql-data Pipeline: `%s` (%s)\n\n", r.Name, r.Status)
	fmt.Fprintf(&b, "- **Steps:** %d total | %d passed | %d resumed | %d failed (%.3fs)\n",
		r.StepsTotal, r.StepsPassed, r.StepsResumed, r.StepsFailed, r.DurationSec)
	if r.RollbackTriggered {
		fmt.Fprintf(&b, "- **Automatic Rollback:** triggered=true succeeded=%v\n", r.RollbackSucceeded)
	}
	b.WriteString("\n| Step | Action | Status | Duration | Summary |\n")
	b.WriteString("| :--- | :--- | :---: | :---: | :--- |\n")
	for _, s := range r.Results {
		sum := s.Summary
		if s.Error != "" {
			sum = "ERROR: " + s.Error
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | **%s** | %.3fs | %s |\n", s.ID, s.Action, s.Status, s.DurationSec, sum)
	}
	return b.String()
}

func strParam(m map[string]any, key, def string) string {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	return fmt.Sprintf("%v", v)
}

func intParam(m map[string]any, key string, def int) int {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	}
	return def
}

func floatParam(m map[string]any, key string, def float64) float64 {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch tv := v.(type) {
	case float64:
		return tv
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	}
	return def
}

func boolParam(m map[string]any, key string, def bool) bool {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	if bv, ok := v.(bool); ok {
		return bv
	}
	return def
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
