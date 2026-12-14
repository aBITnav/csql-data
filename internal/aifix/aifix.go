package aifix

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/sandbox"
)

// FixRequest feeds structured sandbox diagnostics to a migration Fixer.
type FixRequest struct {
	Attempt      int            `json:"attempt"`
	SourceEngine string         `json:"sourceEngine"`
	UpSQL        string         `json:"upSql"`
	DownSQL      string         `json:"downSql"`
	EvalReport   evalmig.Report `json:"evalReport"`
}

// FixProposal carries a candidate repaired up.sql / down.sql pair returned by a Fixer.
type FixProposal struct {
	UpSQL       string   `json:"upSql"`
	DownSQL     string   `json:"downSql"`
	Explanation string   `json:"explanation"`
	Changes     []string `json:"changes,omitempty"`
	Provider    string   `json:"provider"`
	Model       string   `json:"model,omitempty"`
}

// Fixer abstracts the AI or deterministic repair strategy used by the sandbox-verified fix loop.
type Fixer interface {
	Name() string
	ProposeFix(ctx context.Context, req FixRequest) (FixProposal, error)
}

// Options configures the sandbox-verified migration auto-repair loop.
type Options struct {
	DB          *sql.DB
	Engine      conn.Engine
	Database    string
	UpSQL       string
	DownSQL     string
	Assertions  []evalmig.Assertion
	FailOnLocks bool
	MaxAttempts int   // default 3
	Fixer       Fixer // defaults to HeuristicFixer{}
}

// AttemptRecord logs every evaluation and repair pass in the self-healing loop.
type AttemptRecord struct {
	Attempt     int      `json:"attempt"`
	Provider    string   `json:"provider"`
	Explanation string   `json:"explanation,omitempty"`
	Changes     []string `json:"changes,omitempty"`
	Passed      bool     `json:"passed"`
	Reversible  bool     `json:"reversible"`
	LockHazards int      `json:"lockHazards"`
	Errors      []string `json:"errors,omitempty"`
}

// Report returns the final sandbox-verified SQL and full audit trail of repair attempts.
type Report struct {
	Verified      bool            `json:"verified"`
	InitialPassed bool            `json:"initialPassed"`
	AttemptsUsed  int             `json:"attemptsUsed"`
	Provider      string          `json:"provider"`
	FinalUpSQL    string          `json:"finalUpSql"`
	FinalDownSQL  string          `json:"finalDownSql"`
	FinalEval     evalmig.Report  `json:"finalEval"`
	History       []AttemptRecord `json:"history"`
	DurationSec   float64         `json:"durationSeconds"`
}

// Run executes an automated, sandbox-verified migration repair loop:
//  1. Captures a pristine sandbox.Snapshot baseline of DB.
//  2. Runs evalmig.Run on (UpSQL, DownSQL). If it passes, returns Verified=true immediately.
//  3. Otherwise, restores the baseline snapshot, invokes Fixer.ProposeFix with full lock hazards,
//     SQL errors, and residual diffs, and re-verifies inside evalmig.Run up to MaxAttempts.
//  4. Always restores the sandbox baseline on exit so the database is never left half-migrated.
func Run(ctx context.Context, opts Options) (Report, error) {
	start := time.Now()
	if opts.DB == nil {
		return Report{}, fmt.Errorf("DB handle is required")
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 3
	}
	if opts.Fixer == nil {
		opts.Fixer = HeuristicFixer{}
	}

	snapDir, err := os.MkdirTemp("", "csql-aifix-*")
	if err != nil {
		return Report{}, err
	}
	defer os.RemoveAll(snapDir)

	if _, err := sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
		DB:       opts.DB,
		Engine:   opts.Engine,
		Database: opts.Database,
		StoreDir: snapDir,
		Name:     "initial",
	}); err != nil {
		return Report{}, fmt.Errorf("capturing sandbox baseline: %w", err)
	}
	defer func() {
		_, _ = sandbox.Restore(context.Background(), opts.DB, opts.Engine, snapDir, "initial", "")
	}()

	curUp := opts.UpSQL
	curDown := opts.DownSQL

	rep := Report{
		Provider:     opts.Fixer.Name(),
		FinalUpSQL:   curUp,
		FinalDownSQL: curDown,
	}

	// Initial baseline evaluation
	evalRep, err := evalmig.Run(ctx, evalmig.Options{
		DB:          opts.DB,
		Engine:      opts.Engine,
		Database:    opts.Database,
		UpSQL:       curUp,
		DownSQL:     curDown,
		Assertions:  opts.Assertions,
		FailOnLocks: opts.FailOnLocks,
	})
	if err != nil {
		return rep, err
	}
	rep.FinalEval = evalRep
	rep.History = append(rep.History, AttemptRecord{
		Attempt:     0,
		Provider:    "initial",
		Explanation: "initial sandbox evaluation before repair",
		Passed:      evalRep.Passed,
		Reversible:  evalRep.Reversible,
		LockHazards: len(evalRep.LockHazards),
		Errors:      evalRep.Errors,
	})

	if evalRep.Passed {
		rep.InitialPassed = true
		rep.Verified = true
		rep.DurationSec = round3(time.Since(start).Seconds())
		return rep, nil
	}

	for attempt := 1; attempt <= opts.MaxAttempts; attempt++ {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		// Always reset sandbox to pristine baseline before testing a proposed fix.
		if _, rErr := sandbox.Restore(ctx, opts.DB, opts.Engine, snapDir, "initial", ""); rErr != nil {
			return rep, fmt.Errorf("restoring sandbox baseline before attempt %d: %w", attempt, rErr)
		}

		proposal, pErr := opts.Fixer.ProposeFix(ctx, FixRequest{
			Attempt:      attempt,
			SourceEngine: string(opts.Engine),
			UpSQL:        curUp,
			DownSQL:      curDown,
			EvalReport:   evalRep,
		})
		if pErr != nil {
			return rep, fmt.Errorf("fixer attempt %d failed: %w", attempt, pErr)
		}

		curUp = proposal.UpSQL
		curDown = proposal.DownSQL
		rep.AttemptsUsed = attempt
		rep.FinalUpSQL = curUp
		rep.FinalDownSQL = curDown

		evalRep, err = evalmig.Run(ctx, evalmig.Options{
			DB:          opts.DB,
			Engine:      opts.Engine,
			Database:    opts.Database,
			UpSQL:       curUp,
			DownSQL:     curDown,
			Assertions:  opts.Assertions,
			FailOnLocks: opts.FailOnLocks,
		})
		if err != nil {
			return rep, err
		}
		rep.FinalEval = evalRep
		rep.History = append(rep.History, AttemptRecord{
			Attempt:     attempt,
			Provider:    proposal.Provider,
			Explanation: proposal.Explanation,
			Changes:     proposal.Changes,
			Passed:      evalRep.Passed,
			Reversible:  evalRep.Reversible,
			LockHazards: len(evalRep.LockHazards),
			Errors:      evalRep.Errors,
		})

		if evalRep.Passed {
			rep.Verified = true
			break
		}
	}

	rep.DurationSec = round3(time.Since(start).Seconds())
	return rep, nil
}

// HeuristicFixer deterministically repairs common PostgreSQL lock hazards, MySQL/MSSQL idioms,
// and missing down.sql cleanup statements with zero API cost.
type HeuristicFixer struct{}

func (HeuristicFixer) Name() string { return "heuristic-offline" }

var (
	reNotNullNoDefault = regexp.MustCompile(`(?i)(\bALTER\s+TABLE\s+[^\s;]+\s+ADD\s+(?:COLUMN\s+)?[^\s;]+\s+([A-Za-z0-9_()]+)\s+NOT\s+NULL)(\s*;)`)
	reCreateIndexRaw   = regexp.MustCompile(`(?i)\bCREATE\s+(UNIQUE\s+)?INDEX\b`)
	reDropTableNoGuard = regexp.MustCompile(`(?i)\bDROP\s+TABLE\s+(?:(IF\s+EXISTS\s+))?([A-Za-z0-9_."]+)`)
	reAddFKRaw         = regexp.MustCompile(`(?i)(ADD\s+CONSTRAINT\s+[^\s;]+\s+FOREIGN\s+KEY\s*\([^)]+\)\s+REFERENCES\s+[^;]+)(;)`)
	reIFNULL           = regexp.MustCompile(`(?i)\b(?:IFNULL|ISNULL|NVL)\s*\(`)
	reGetDate          = regexp.MustCompile(`(?i)(?:\bGETDATE\s*\(\s*\)|\bNOW\s*\(\s*\)|\bSYSDATE\b)`)
	reAutoInc          = regexp.MustCompile(`(?i)\bAUTO_INCREMENT\b`)
)

func (HeuristicFixer) ProposeFix(_ context.Context, req FixRequest) (FixProposal, error) {
	up := req.UpSQL
	down := req.DownSQL
	var changes []string
	isSQLite := strings.EqualFold(req.SourceEngine, string(conn.EngineSQLite))

	// 1. Repair ADD COLUMN ... NOT NULL without DEFAULT (fixes PG lock BLOCKER & SQLite runtime error)
	if reNotNullNoDefault.MatchString(up) {
		up = reNotNullNoDefault.ReplaceAllStringFunc(up, func(m string) string {
			if strings.Contains(strings.ToUpper(m), "DEFAULT") {
				return m
			}
			sub := reNotNullNoDefault.FindStringSubmatch(m)
			defVal := "''"
			if len(sub) >= 3 {
				dt := strings.ToUpper(sub[2])
				switch {
				case strings.Contains(dt, "INT"), strings.Contains(dt, "NUMERIC"), strings.Contains(dt, "DECIMAL"), strings.Contains(dt, "FLOAT"), strings.Contains(dt, "DOUBLE"), strings.Contains(dt, "REAL"):
					defVal = "0"
				case strings.Contains(dt, "BOOL"):
					defVal = "FALSE"
				}
			}
			changes = append(changes, fmt.Sprintf("Added DEFAULT %s to NOT NULL ADD COLUMN to prevent table rewrite lock", defVal))
			return sub[1] + " DEFAULT " + defVal + sub[3]
		})
	}

	// 2. Repair CREATE [UNIQUE] INDEX -> CREATE [UNIQUE] INDEX CONCURRENTLY (on PostgreSQL targets)
	if !isSQLite && reCreateIndexRaw.MatchString(up) && !strings.Contains(strings.ToUpper(up), "CONCURRENTLY") {
		up = reCreateIndexRaw.ReplaceAllStringFunc(up, func(m string) string {
			if strings.Contains(strings.ToUpper(m), "CONCURRENTLY") {
				return m
			}
			changes = append(changes, "Converted CREATE INDEX to CREATE INDEX CONCURRENTLY")
			return m + " CONCURRENTLY"
		})
	}

	// 3. Add NOT VALID to ADD CONSTRAINT FOREIGN KEY on Postgres
	if !isSQLite && reAddFKRaw.MatchString(up) && !strings.Contains(strings.ToUpper(up), "NOT VALID") {
		up = reAddFKRaw.ReplaceAllString(up, "$1 NOT VALID$2")
		changes = append(changes, "Appended NOT VALID to ADD CONSTRAINT FOREIGN KEY")
	}

	// 4. Add lock_timeout guard on PostgreSQL ALTER TABLE scripts
	if !isSQLite && strings.Contains(strings.ToUpper(up), "ALTER TABLE") && !strings.Contains(strings.ToLower(up), "lock_timeout") {
		up = "SET lock_timeout = '5s';\n" + up
		changes = append(changes, "Prepended SET lock_timeout = '5s' guard")
	}

	// 5. Translate common MySQL/MSSQL/Oracle dialect expressions causing syntax errors
	if reIFNULL.MatchString(up) {
		up = reIFNULL.ReplaceAllString(up, "COALESCE(")
		changes = append(changes, "Rewrote IFNULL/ISNULL/NVL -> COALESCE")
	}
	if reGetDate.MatchString(up) {
		up = reGetDate.ReplaceAllString(up, "CURRENT_TIMESTAMP")
		changes = append(changes, "Rewrote GETDATE()/SYSDATE/NOW() -> CURRENT_TIMESTAMP")
	}
	if reAutoInc.MatchString(up) {
		if isSQLite {
			up = reAutoInc.ReplaceAllString(up, "AUTOINCREMENT")
		} else {
			up = reAutoInc.ReplaceAllString(up, "GENERATED BY DEFAULT AS IDENTITY")
		}
		changes = append(changes, "Rewrote AUTO_INCREMENT to target identity syntax")
	}

	// 6. Add IF EXISTS guard to DROP TABLE statements in down.sql
	if strings.TrimSpace(down) != "" && reDropTableNoGuard.MatchString(down) {
		down = reDropTableNoGuard.ReplaceAllStringFunc(down, func(m string) string {
			if strings.Contains(strings.ToUpper(m), "IF EXISTS") {
				return m
			}
			sub := reDropTableNoGuard.FindStringSubmatch(m)
			changes = append(changes, fmt.Sprintf("Added IF EXISTS guard on DROP TABLE %s", sub[2]))
			return "DROP TABLE IF EXISTS " + sub[2]
		})
	}

	// 7. Auto-synthesize missing DROP TABLE / DROP COLUMN in down.sql from ResidualDiff
	if req.EvalReport.ResidualDiff != nil {
		var extras []string
		for _, tbl := range req.EvalReport.ResidualDiff.TablesAdded {
			stmt := fmt.Sprintf("DROP TABLE IF EXISTS %s;", tbl)
			if !strings.Contains(strings.ToLower(down), strings.ToLower(tbl)) {
				extras = append(extras, stmt)
				changes = append(changes, fmt.Sprintf("Appended %s to down.sql for byte-for-byte reversibility", stmt))
			}
		}
		for _, td := range req.EvalReport.ResidualDiff.TableDiffs {
			for _, col := range td.ColumnsAdded {
				stmt := fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s;", td.Table, col)
				if !strings.Contains(strings.ToLower(down), strings.ToLower(col)) {
					extras = append(extras, stmt)
					changes = append(changes, fmt.Sprintf("Appended %s to down.sql for reversibility", stmt))
				}
			}
		}
		if len(extras) > 0 {
			if strings.TrimSpace(down) != "" && !strings.HasSuffix(strings.TrimSpace(down), ";") {
				down = strings.TrimSpace(down) + ";"
			}
			down = strings.TrimSpace(down + "\n" + strings.Join(extras, "\n"))
		}
	}

	// 8. If SQLite had a CREATE INDEX lock-hazard BLOCKER in FailOnLocks mode, note that SQLite cannot run CONCURRENTLY;
	// on Postgres it was already rewritten above. If no rule matched, return original SQL cleanly.
	expl := "Applied deterministic lock-hazard, dialect, and reversibility repairs"
	if len(changes) == 0 {
		expl = "No additional deterministic heuristic rewrites matched"
	}

	return FixProposal{
		UpSQL:       up,
		DownSQL:     down,
		Explanation: expl,
		Changes:     changes,
		Provider:    "heuristic-offline",
	}, nil
}

// GeminiFixer invokes the Gemini generateContent API with structured JSON output and 429 exponential backoff.
type GeminiFixer struct {
	APIKey     string
	Model      string // default "gemini-2.5-flash"
	Endpoint   string // default "https://generativelanguage.googleapis.com"
	HTTPClient *http.Client
	MaxRetries int // default 3
}

func (g *GeminiFixer) Name() string {
	m := g.Model
	if m == "" {
		m = "gemini-2.5-flash"
	}
	return "gemini:" + m
}

func (g *GeminiFixer) ProposeFix(ctx context.Context, req FixRequest) (FixProposal, error) {
	key := g.APIKey
	if key == "" {
		key = os.Getenv("GEMINI_API_KEY")
	}
	if key == "" {
		return FixProposal{}, fmt.Errorf("GEMINI_API_KEY is required for GeminiFixer (or use --provider heuristic)")
	}
	model := g.Model
	if model == "" {
		model = "gemini-2.5-flash"
	}
	endpoint := strings.TrimRight(g.Endpoint, "/")
	if endpoint == "" {
		endpoint = "https://generativelanguage.googleapis.com"
	}
	client := g.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	maxRetries := g.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}

	diagJSON, _ := json.MarshalIndent(req.EvalReport, "", "  ")
	prompt := fmt.Sprintf(`You are a senior PostgreSQL & Cloud SQL migration safety engineer.
Repair the following migration scripts so they pass sandbox verification (zero BLOCKER lock hazards, zero SQL errors, all assertions pass, and byte-for-byte down.sql reversibility).

Target Engine: %s
Attempt: %d

--- CURRENT up.sql ---
%s

--- CURRENT down.sql ---
%s

--- SANDBOX EVAL DIAGNOSTICS ---
%s

Return ONLY valid JSON matching:
{"upSql": "...", "downSql": "...", "explanation": "...", "changes": ["..."]}`,
		req.SourceEngine, req.Attempt, req.UpSQL, req.DownSQL, string(diagJSON))

	bodyMap := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt}}},
		},
		"generationConfig": map[string]any{
			"temperature":      0.1,
			"responseMimeType": "application/json",
		},
	}
	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return FixProposal{}, err
	}

	url := fmt.Sprintf("%s/v1beta/models/%s:generateContent?key=%s", endpoint, model, key)
	var lastErr error
	for try := 0; try <= maxRetries; try++ {
		if try > 0 {
			backoff := time.Duration(100*(1<<(try-1))) * time.Millisecond
			select {
			case <-ctx.Done():
				return FixProposal{}, ctx.Err()
			case <-time.After(backoff):
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			return FixProposal{}, err
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = err
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("gemini API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return FixProposal{}, fmt.Errorf("gemini API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}

		var apiResp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(raw, &apiResp); err != nil {
			return FixProposal{}, fmt.Errorf("decoding gemini response: %w", err)
		}
		if len(apiResp.Candidates) == 0 || len(apiResp.Candidates[0].Content.Parts) == 0 {
			return FixProposal{}, fmt.Errorf("gemini response contained no candidate text")
		}

		txt := stripMarkdownFence(apiResp.Candidates[0].Content.Parts[0].Text)
		var prop FixProposal
		if err := json.Unmarshal([]byte(txt), &prop); err != nil {
			return FixProposal{}, fmt.Errorf("parsing gemini fix JSON: %w", err)
		}
		prop.Provider = "gemini"
		prop.Model = model
		if strings.TrimSpace(prop.UpSQL) == "" {
			prop.UpSQL = req.UpSQL
		}
		return prop, nil
	}
	return FixProposal{}, fmt.Errorf("gemini API exhausted retries: %w", lastErr)
}

func stripMarkdownFence(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
	}
	return strings.TrimSpace(s)
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
