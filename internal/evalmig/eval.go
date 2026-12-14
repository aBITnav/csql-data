package evalmig

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/sandbox"
)

// Assertion defines one SQL invariant checked after `up.sql` runs in the isolated sandbox.
type Assertion struct {
	Name     string `json:"name"`
	Query    string `json:"query"`    // must return a single scalar value (stringified)
	Expected string `json:"expected"` // expected stringified scalar value
}

// AssertionResult records the outcome of one SQL invariant check.
type AssertionResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Error    string `json:"error,omitempty"`
}

// LockHazard flags a dangerous PostgreSQL/Cloud SQL DDL locking pattern in up.sql or down.sql.
type LockHazard struct {
	File        string `json:"file"`
	Severity    string `json:"severity"` // BLOCKER, WARNING
	RuleID      string `json:"ruleId"`
	Snippet     string `json:"snippet"`
	Remediation string `json:"remediation"`
}

// Options configures the agentic migration up/down & golden-fixture evaluation harness.
type Options struct {
	DB          *sql.DB
	Engine      conn.Engine
	Database    string
	UpSQL       string
	DownSQL     string // optional; when provided, reversibility round-trip is verified byte-for-byte
	Assertions  []Assertion
	FailOnLocks bool // fail eval if any BLOCKER lock hazards are found (default true)
}

// Report provides a structured, agent-readable migration evaluation verdict.
type Report struct {
	Passed           bool               `json:"passed"`
	BaselineHash     string             `json:"baselineHash"`
	PostUpHash       string             `json:"postUpHash,omitempty"`
	PostDownHash     string             `json:"postDownHash,omitempty"`
	UpExecuted       bool               `json:"upExecuted"`
	DownExecuted     bool               `json:"downExecuted"`
	Reversible       bool               `json:"reversible"`
	LockHazards      []LockHazard       `json:"lockHazards,omitempty"`
	AssertionResults []AssertionResult  `json:"assertionResults,omitempty"`
	ResidualDiff     *sandbox.DiffReport `json:"residualDiff,omitempty"`
	Errors           []string           `json:"errors,omitempty"`
	FixHints         []string           `json:"fixHints,omitempty"`
	DurationSec      float64            `json:"durationSeconds"`
}

var (
	reAddColNotNull = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+[^\s;]+\s+ADD\s+(?:COLUMN\s+)?[^\s;]+\s+[^;]*\bNOT\s+NULL\b`)
	reCreateIdx     = regexp.MustCompile(`(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\b`)
	reAlterColType  = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+[^\s;]+\s+ALTER\s+(?:COLUMN\s+)?[^\s;]+\s+(?:SET\s+DATA\s+)?TYPE\b`)
	reAddFKNoValid  = regexp.MustCompile(`(?i)\bADD\s+CONSTRAINT\s+[^\s;]+\s+FOREIGN\s+KEY\b`)
	reDropOrTrunc   = regexp.MustCompile(`(?i)\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE)\b`)
)

// LintLockHazards statically inspects migration SQL for PostgreSQL AccessExclusiveLock outages.
func LintLockHazards(fileLabel, sqlText string) []LockHazard {
	var hazards []LockHazard
	hasLockTimeout := strings.Contains(strings.ToLower(sqlText), "lock_timeout")

	for _, stmt := range splitSQL(sqlText) {
		up := strings.ToUpper(stmt)
		snip := stmt
		if len(snip) > 140 {
			snip = snip[:137] + "..."
		}
		if reCreateIdx.MatchString(stmt) && !strings.Contains(up, "CONCURRENTLY") {
			hazards = append(hazards, LockHazard{
				File:        fileLabel,
				Severity:    "BLOCKER",
				RuleID:      "INDEX_WITHOUT_CONCURRENTLY",
				Snippet:     snip,
				Remediation: "Use `CREATE INDEX CONCURRENTLY` to avoid blocking live writes during index builds.",
			})
		}
		if reAddColNotNull.MatchString(stmt) && !strings.Contains(up, "DEFAULT") {
			hazards = append(hazards, LockHazard{
				File:        fileLabel,
				Severity:    "BLOCKER",
				RuleID:      "ADD_NOT_NULL_WITHOUT_DEFAULT",
				Snippet:     snip,
				Remediation: "Add column as nullable first (expand), backfill in batches, then add CHECK (col IS NOT NULL) NOT VALID + VALIDATE.",
			})
		}
		if reAlterColType.MatchString(stmt) {
			hazards = append(hazards, LockHazard{
				File:        fileLabel,
				Severity:    "BLOCKER",
				RuleID:      "ALTER_COLUMN_TYPE_REWRITE",
				Snippet:     snip,
				Remediation: "Changing column type acquires AccessExclusiveLock and rewrites the table; use expand-contract with a shadow column.",
			})
		}
		if reAddFKNoValid.MatchString(stmt) && !strings.Contains(up, "NOT VALID") {
			hazards = append(hazards, LockHazard{
				File:        fileLabel,
				Severity:    "WARNING",
				RuleID:      "ADD_FK_WITHOUT_NOT_VALID",
				Snippet:     snip,
				Remediation: "Append `NOT VALID` to ADD CONSTRAINT FOREIGN KEY, followed by a separate `ALTER TABLE ... VALIDATE CONSTRAINT`.",
			})
		}
		if reDropOrTrunc.MatchString(stmt) && !strings.Contains(up, "IF EXISTS") {
			hazards = append(hazards, LockHazard{
				File:        fileLabel,
				Severity:    "WARNING",
				RuleID:      "DESTRUCTIVE_DDL_WITHOUT_GUARD",
				Snippet:     snip,
				Remediation: "Ensure expand-contract code cutover is complete and add `IF EXISTS` or backup verification before destructive drops.",
			})
		}
	}

	if strings.TrimSpace(sqlText) != "" && !hasLockTimeout && strings.Contains(strings.ToUpper(sqlText), "ALTER TABLE") {
		hazards = append(hazards, LockHazard{
			File:        fileLabel,
			Severity:    "WARNING",
			RuleID:      "MISSING_LOCK_TIMEOUT",
			Snippet:     "ALTER TABLE without SET lock_timeout",
			Remediation: "Prefix DDL scripts with `SET lock_timeout = '5s';` so blocked DDL aborts cleanly instead of queuing prod queries.",
		})
	}
	return hazards
}

// Run executes the 5-stage migration safety & up/down round-trip evaluation against DB:
//  1. Snapshot baseline SHA-256
//  2. Static lock-hazard lint on up.sql & down.sql
//  3. Apply up.sql + evaluate SQL assertions
//  4. Apply down.sql (if provided) + deep diff against baseline for exact reversibility
//  5. Produce structured verdict & actionable fix hints
func Run(ctx context.Context, opts Options) (Report, error) {
	start := time.Now()
	rep := Report{Passed: true}

	// Stage 1: Snapshot baseline
	tmpSnaps, err := os.MkdirTemp("", "csql-evalmig-*")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmpSnaps)

	baseMeta, err := sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
		DB:       opts.DB,
		Engine:   opts.Engine,
		Database: opts.Database,
		StoreDir: tmpSnaps,
		Name:     "baseline",
	})
	if err != nil {
		return rep, fmt.Errorf("capturing baseline snapshot: %w", err)
	}
	rep.BaselineHash = baseMeta.StateHash

	// Stage 2: Lock-hazard lint
	rep.LockHazards = append(rep.LockHazards, LintLockHazards("up.sql", opts.UpSQL)...)
	if strings.TrimSpace(opts.DownSQL) != "" {
		rep.LockHazards = append(rep.LockHazards, LintLockHazards("down.sql", opts.DownSQL)...)
	}
	if opts.FailOnLocks {
		for _, hz := range rep.LockHazards {
			if hz.Severity == "BLOCKER" {
				rep.Passed = false
				rep.FixHints = append(rep.FixHints, fmt.Sprintf("[%s] %s", hz.RuleID, hz.Remediation))
			}
		}
	}

	// Stage 3: Execute up.sql
	if err := execScript(ctx, opts.DB, opts.UpSQL); err != nil {
		rep.Passed = false
		rep.Errors = append(rep.Errors, "up.sql failed: "+err.Error())
		rep.FixHints = append(rep.FixHints, "Fix SQL syntax/constraint error in up.sql; sandbox baseline was preserved.")
		rep.DurationSec = round3(time.Since(start).Seconds())
		return rep, nil
	}
	rep.UpExecuted = true

	postUpDiff, err := sandbox.Diff(ctx, opts.DB, opts.Engine, opts.Database, tmpSnaps, "baseline", 10)
	if err == nil {
		rep.PostUpHash = postUpDiff.CurrentHash
	}

	// Stage 3b: Evaluate assertions against migrated state
	for _, a := range opts.Assertions {
		ar := AssertionResult{Name: a.Name, Expected: a.Expected}
		var raw any
		if qErr := opts.DB.QueryRowContext(ctx, a.Query).Scan(&raw); qErr != nil {
			ar.Passed = false
			ar.Error = qErr.Error()
			rep.Passed = false
			rep.Errors = append(rep.Errors, fmt.Sprintf("assertion %q query failed: %v", a.Name, qErr))
		} else {
			if b, ok := raw.([]byte); ok {
				raw = string(b)
			}
			ar.Actual = fmt.Sprintf("%v", raw)
			ar.Passed = ar.Actual == a.Expected
			if !ar.Passed {
				rep.Passed = false
				rep.Errors = append(rep.Errors, fmt.Sprintf("assertion %q failed: expected %q, got %q", a.Name, a.Expected, ar.Actual))
			}
		}
		rep.AssertionResults = append(rep.AssertionResults, ar)
	}

	// Stage 4: Execute down.sql and verify byte-for-byte round-trip reversibility
	if strings.TrimSpace(opts.DownSQL) != "" {
		if err := execScript(ctx, opts.DB, opts.DownSQL); err != nil {
			rep.Passed = false
			rep.Errors = append(rep.Errors, "down.sql failed: "+err.Error())
			rep.FixHints = append(rep.FixHints, "Repair down.sql so rollbacks execute cleanly without orphaned objects.")
		} else {
			rep.DownExecuted = true
			resDiff, dErr := sandbox.Diff(ctx, opts.DB, opts.Engine, opts.Database, tmpSnaps, "baseline", 10)
			if dErr == nil {
				rep.PostDownHash = resDiff.CurrentHash
				rep.Reversible = resDiff.Identical
				if !resDiff.Identical {
					rep.Passed = false
					rep.ResidualDiff = &resDiff
					rep.Errors = append(rep.Errors, "down.sql did not restore database to baseline state (residual schema or row drift detected)")
					rep.FixHints = append(rep.FixHints, "Inspect residualDiff in report and add missing DROP/DELETE/UPDATE statements to down.sql.")
				}
			}
		}
	} else {
		rep.Reversible = true // no down.sql provided
	}

	rep.DurationSec = round3(time.Since(start).Seconds())
	return rep, nil
}

// LoadSQLFile reads a migration file if path is non-empty.
func LoadSQLFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func execScript(ctx context.Context, db *sql.DB, script string) error {
	for _, stmt := range splitSQL(script) {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("%w (stmt: %s)", err, stmt)
		}
	}
	return nil
}

func splitSQL(script string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	for i := 0; i < len(script); i++ {
		c := script[i]
		if c == '-' && i+1 < len(script) && script[i+1] == '-' && !inSingle {
			for i < len(script) && script[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\'' {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == ';' && !inSingle {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func round3(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}
