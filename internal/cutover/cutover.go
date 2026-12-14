package cutover

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/cdc"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/verify"
)

// Options configures the zero-downtime migration cutover orchestrator.
type Options struct {
	SourceDB        *sql.DB
	SourceEngine    conn.Engine
	SourceName      string
	TargetDB        *sql.DB
	TargetEngine    conn.Engine
	TargetName      string
	WatermarkCol    string
	StateFile       string
	OutDir          string // directory to write cutover_report.json, sequence_sync.sql, and rollback_plan.json
	DryRun          bool   // if true, generate sequence sync & freeze/rollback plans without mutating target
	VerifyDeep      bool   // run row-by-row SHA-256 verification before sign-off (default true)
	RepairOnDrift   bool   // auto-heal drifted rows during final cutover check
}

// StepResult records one stage of the cutover checklist.
type StepResult struct {
	Name        string  `json:"name"`
	Status      string  `json:"status"` // PASSED, DRY_RUN, FAILED, SKIPPED
	Detail      string  `json:"detail"`
	DurationSec float64 `json:"durationSeconds"`
}

// RollbackPlan captures instant reverse-cutover commands in case post-switchover p99 regresses.
type RollbackPlan struct {
	GeneratedAt       time.Time `json:"generatedAt"`
	SourceUnfreezeSQL string    `json:"sourceUnfreezeSql"`
	ReverseSyncCmd    string    `json:"reverseSyncCmd"`
	Checklist         []string  `json:"checklist"`
}

// Report summarizes the complete cutover execution, sequence alignment SQL, verification, and rollback plan.
type Report struct {
	StartedAt        time.Time    `json:"startedAt"`
	CompletedAt      time.Time    `json:"completedAt"`
	ReadyForTraffic  bool         `json:"readyForTraffic"`
	DryRun           bool         `json:"dryRun"`
	FinalDeltaRows   int64        `json:"finalDeltaRows"`
	SequencesSynced  int          `json:"sequencesSynced"`
	VerifyMatched    bool         `json:"verifyMatched"`
	FreezeSourceSQL  string       `json:"freezeSourceSql"`
	SequenceSyncSQL  string       `json:"sequenceSyncSql"`
	Steps            []StepResult `json:"steps"`
	Rollback         RollbackPlan `json:"rollbackPlan"`
	ArtifactsWritten []string     `json:"artifactsWritten,omitempty"`
}

// Run executes the 5-stage zero-downtime cutover state machine:
//  1. Final CDC delta drain (bring lag to 0)
//  2. Emit engine-specific source write-freeze SQL
//  3. Synchronize all PostgreSQL IDENTITY / SERIAL sequences (`setval(max(id))`)
//  4. Final deep SHA-256 verification (with optional --repair)
//  5. Generate instant reverse-sync rollback plan & audit artifacts
func Run(ctx context.Context, opts Options) (Report, error) {
	rep := Report{
		StartedAt:       time.Now().UTC(),
		DryRun:          opts.DryRun,
		FreezeSourceSQL: buildFreezeSQL(opts.SourceEngine, opts.SourceName),
	}

	// Stage 1: Final CDC delta drain
	s1 := time.Now()
	if !opts.DryRun {
		syncRep, err := cdc.Run(ctx, cdc.SyncOptions{
			SourceDB:     opts.SourceDB,
			SourceEng:    opts.SourceEngine,
			SourceName:   opts.SourceName,
			TargetDB:     opts.TargetDB,
			TargetEng:    opts.TargetEngine,
			ConvertOpts:  convert.DefaultOptions(),
			WatermarkCol: opts.WatermarkCol,
			StateFile:    opts.StateFile,
			Continuous:   false,
		})
		if err != nil {
			rep.Steps = append(rep.Steps, StepResult{Name: "final_cdc_drain", Status: "FAILED", Detail: err.Error(), DurationSec: dur(s1)})
			return rep, fmt.Errorf("cutover final CDC drain failed: %w", err)
		}
		rep.FinalDeltaRows = syncRep.EventsApplied
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "final_cdc_drain",
			Status:      "PASSED",
			Detail:      fmt.Sprintf("Drained %d incremental delta row(s) across %d table(s); CDC lag = 0", syncRep.EventsApplied, syncRep.TablesSynced),
			DurationSec: dur(s1),
		})
	} else {
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "final_cdc_drain",
			Status:      "DRY_RUN",
			Detail:      "Would drain final incremental delta from source -> target before cutover",
			DurationSec: dur(s1),
		})
	}

	// Stage 2: Source Write-Freeze Runbook
	s2 := time.Now()
	rep.Steps = append(rep.Steps, StepResult{
		Name:        "source_write_freeze_sql",
		Status:      "PASSED",
		Detail:      fmt.Sprintf("Prepared %s write-freeze SQL (%d bytes)", opts.SourceEngine, len(rep.FreezeSourceSQL)),
		DurationSec: dur(s2),
	})

	// Stage 3: Auto-synchronize PostgreSQL sequences (`setval(max(id))`)
	s3 := time.Now()
	targetSchema, err := catalog.Introspect(ctx, opts.TargetDB, opts.TargetEngine, opts.TargetName)
	if err != nil {
		return rep, fmt.Errorf("introspecting target for sequence sync: %w", err)
	}
	seqSQL, seqStmts := buildSequenceSyncSQL(targetSchema, opts.TargetEngine)
	rep.SequenceSyncSQL = seqSQL
	if opts.DryRun {
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "sequence_sync",
			Status:      "DRY_RUN",
			Detail:      fmt.Sprintf("Generated %d sequence alignment statement(s)", len(seqStmts)),
			DurationSec: dur(s3),
		})
	} else if opts.TargetEngine == conn.EnginePostgres {
		for _, stmt := range seqStmts {
			if _, err := opts.TargetDB.ExecContext(ctx, stmt); err != nil {
				rep.Steps = append(rep.Steps, StepResult{Name: "sequence_sync", Status: "FAILED", Detail: err.Error(), DurationSec: dur(s3)})
				return rep, fmt.Errorf("executing sequence sync %q: %w", stmt, err)
			}
			rep.SequencesSynced++
		}
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "sequence_sync",
			Status:      "PASSED",
			Detail:      fmt.Sprintf("Synchronized %d PostgreSQL sequence(s) to MAX(pk)", rep.SequencesSynced),
			DurationSec: dur(s3),
		})
	} else {
		rep.SequencesSynced = len(seqStmts)
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "sequence_sync",
			Status:      "PASSED",
			Detail:      fmt.Sprintf("Generated %d sequence alignment statement(s) for PostgreSQL cutover (target engine=%s)", len(seqStmts), opts.TargetEngine),
			DurationSec: dur(s3),
		})
	}

	// Stage 4: Final Deep SHA-256 Verification
	s4 := time.Now()
	if opts.VerifyDeep {
		srcSchema, err := catalog.Introspect(ctx, opts.SourceDB, opts.SourceEngine, opts.SourceName)
		if err != nil {
			rep.Steps = append(rep.Steps, StepResult{Name: "deep_sha256_verify", Status: "FAILED", Detail: err.Error(), DurationSec: dur(s4)})
			return rep, fmt.Errorf("introspecting source for deep verify: %w", err)
		}
		vRep, err := verify.RunDeep(ctx, verify.DeepOptions{
			SourceDB:    opts.SourceDB,
			SourceEng:   opts.SourceEngine,
			TargetDB:    opts.TargetDB,
			TargetEng:   opts.TargetEngine,
			Tables:      srcSchema.Tables,
			ConvertOpts: convert.DefaultOptions(),
			Repair:      opts.RepairOnDrift && !opts.DryRun,
		})
		if err != nil {
			rep.Steps = append(rep.Steps, StepResult{Name: "deep_sha256_verify", Status: "FAILED", Detail: err.Error(), DurationSec: dur(s4)})
			return rep, fmt.Errorf("cutover deep verify failed: %w", err)
		}
		rep.VerifyMatched = vRep.AllMatched
		status := "PASSED"
		if !vRep.AllMatched {
			status = "FAILED"
		}
		rep.Steps = append(rep.Steps, StepResult{
			Name:        "deep_sha256_verify",
			Status:      status,
			Detail:      fmt.Sprintf("Verified %d tables (matched=%v, repaired=%d)", len(vRep.Tables), vRep.AllMatched, vRep.TotalRepaired),
			DurationSec: dur(s4),
		})
	} else {
		rep.VerifyMatched = true
		rep.Steps = append(rep.Steps, StepResult{Name: "deep_sha256_verify", Status: "SKIPPED", Detail: "Skipped by --verify-deep=false", DurationSec: dur(s4)})
	}

	// Stage 5: Instant Rollback Plan
	rep.Rollback = RollbackPlan{
		GeneratedAt:       time.Now().UTC(),
		SourceUnfreezeSQL: buildUnfreezeSQL(opts.SourceEngine, opts.SourceName),
		ReverseSyncCmd:    "csql-data sync --source <NEW_POSTGRES_URI> --target <OLD_SOURCE_URI> --watermark updated_at --continuous",
		Checklist: []string{
			"1. Pause writes to new PostgreSQL target (revoke app write role or set default_transaction_read_only = on).",
			"2. Unfreeze original source database using SourceUnfreezeSQL.",
			"3. Run ReverseSyncCmd to copy any post-cutover writes back from PostgreSQL -> original source.",
			"4. Point application connection string / Cloud SQL Auth Proxy back to original source and verify p99 latency.",
		},
	}

	rep.ReadyForTraffic = rep.VerifyMatched
	rep.CompletedAt = time.Now().UTC()

	if opts.OutDir != "" {
		if err := writeCutoverArtifacts(opts.OutDir, &rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func buildFreezeSQL(engine conn.Engine, dbName string) string {
	switch engine {
	case conn.EngineMySQL:
		return "-- MySQL write-freeze for final cutover window:\nFLUSH TABLES WITH READ LOCK;\nSET GLOBAL read_only = ON;\nSET GLOBAL super_read_only = ON;\n"
	case conn.EngineSQLServer:
		if dbName == "" {
			dbName = "AppDB"
		}
		return fmt.Sprintf("-- SQL Server write-freeze for final cutover window:\nALTER DATABASE [%s] SET READ_ONLY WITH ROLLBACK IMMEDIATE;\n", dbName)
	case conn.EnginePostgres:
		if dbName == "" {
			dbName = "postgres"
		}
		return fmt.Sprintf("-- PostgreSQL write-freeze for final cutover window:\nALTER DATABASE %s SET default_transaction_read_only = on;\n", convert.QuotePGIdent(dbName))
	default:
		return "-- Source write-freeze: stop application writers before final delta drain.\n"
	}
}

func buildUnfreezeSQL(engine conn.Engine, dbName string) string {
	switch engine {
	case conn.EngineMySQL:
		return "SET GLOBAL super_read_only = OFF;\nSET GLOBAL read_only = OFF;\nUNLOCK TABLES;\n"
	case conn.EngineSQLServer:
		if dbName == "" {
			dbName = "AppDB"
		}
		return fmt.Sprintf("ALTER DATABASE [%s] SET READ_WRITE WITH ROLLBACK IMMEDIATE;\n", dbName)
	case conn.EnginePostgres:
		if dbName == "" {
			dbName = "postgres"
		}
		return fmt.Sprintf("ALTER DATABASE %s SET default_transaction_read_only = off;\n", convert.QuotePGIdent(dbName))
	default:
		return "-- Re-enable application writers on original source.\n"
	}
}

func buildSequenceSyncSQL(ds catalog.DatabaseSchema, _ conn.Engine) (string, []string) {
	var buf strings.Builder
	buf.WriteString("-- Auto-generated PostgreSQL Sequence Alignment (prevents duplicate-key errors after cutover)\n")
	var stmts []string
	for _, tbl := range ds.Tables {
		if len(tbl.PrimaryKey) != 1 {
			continue
		}
		pkCol := tbl.PrimaryKey[0]
		isInt := false
		for _, c := range tbl.Columns {
			if strings.EqualFold(c.Name, pkCol) {
				low := strings.ToLower(c.RawType + " " + c.DataType)
				if c.AutoIncrement || strings.Contains(low, "int") || strings.Contains(low, "serial") {
					isInt = true
				}
			}
		}
		if !isInt {
			continue
		}
		schema := tbl.Schema
		if schema == "" || strings.EqualFold(schema, "main") {
			schema = "public"
		}
		pgTbl := convert.NormalizeIdent(tbl.Name, false)
		pgCol := convert.NormalizeIdent(pkCol, false)
		qual := fmt.Sprintf("%s.%s", convert.QuotePGIdent(schema), convert.QuotePGIdent(pgTbl))
		stmt := fmt.Sprintf(
			"SELECT setval(pg_get_serial_sequence('%s.%s', '%s'), COALESCE((SELECT MAX(%s) FROM %s), 1), (SELECT MAX(%s) IS NOT NULL FROM %s));",
			schema, pgTbl, pgCol, convert.QuotePGIdent(pgCol), qual, convert.QuotePGIdent(pgCol), qual,
		)
		stmts = append(stmts, stmt)
		buf.WriteString(stmt + "\n")
	}
	return buf.String(), stmts
}

func writeCutoverArtifacts(outDir string, rep *Report) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	write := func(name string, data []byte) error {
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		rep.ArtifactsWritten = append(rep.ArtifactsWritten, p)
		return nil
	}
	if err := write("01_freeze_source.sql", []byte(rep.FreezeSourceSQL)); err != nil {
		return err
	}
	if err := write("02_sequence_sync.sql", []byte(rep.SequenceSyncSQL)); err != nil {
		return err
	}
	rb, _ := json.MarshalIndent(rep.Rollback, "", "  ")
	if err := write("03_rollback_plan.json", append(rb, '\n')); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	return write("cutover_report.json", append(raw, '\n'))
}

func dur(start time.Time) float64 {
	return float64(int64(time.Since(start).Seconds()*1000+0.5)) / 1000
}
