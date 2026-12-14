package preflight

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

// Severity classifies a pre-flight migration blocker or warning.
type Severity string

const (
	SeverityBlocker Severity = "BLOCKER"
	SeverityWarning Severity = "WARNING"
	SeverityInfo    Severity = "INFO"
)

// Issue represents one pre-flight readiness issue found in schema, data, or engine config.
type Issue struct {
	Code        string   `json:"code"`
	Severity    Severity `json:"severity"`
	Object      string   `json:"object"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation,omitempty"`
	FixSQL      string   `json:"fixSql,omitempty"`
	SampleCount int64    `json:"sampleCount,omitempty"`
}

// Options configures the pre-flight migration readiness doctor.
type Options struct {
	DB               *sql.DB // optional live database handle (nil for DDL-only preflight)
	Engine           conn.Engine
	Database         string
	Schema           *catalog.DatabaseSchema // optional pre-parsed schema (if DB == nil)
	SampleRows       int                     // rows sampled per table for NUL/UTF-8/zero-date/blob inspection (default 1000)
	MaxRowBytes      int                     // row/blob warning threshold in bytes (default 30MB = GCP DMS cap)
	TargetDialect    convert.TargetDialect
}

// Report summarizes all DMS & PostgreSQL migration readiness checks plus runnable fix-it SQL.
type Report struct {
	SourceEngine        conn.Engine `json:"sourceEngine"`
	TargetDialect       string      `json:"targetDialect"`
	ReadinessScore      int         `json:"readinessScore"` // 0..100
	TablesChecked       int         `json:"tablesChecked"`
	RowsSampled         int64       `json:"rowsSampled"`
	Blockers            int         `json:"blockers"`
	Warnings            int         `json:"warnings"`
	Infos               int         `json:"infos"`
	EstimatedSizeMB     float64     `json:"estimatedSizeMb"`
	EstimatedWALMB      float64     `json:"estimatedWalMb"`
	EstimatedMinutes    float64     `json:"estimatedMinutes"`
	Issues              []Issue     `json:"issues"`
	FixItSQL            string      `json:"fixItSql"`
}

// Run executes comprehensive schema, data-anomaly, and replication-config pre-flight checks.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.SampleRows <= 0 {
		opts.SampleRows = 1000
	}
	if opts.MaxRowBytes <= 0 {
		opts.MaxRowBytes = 30 * 1024 * 1024 // 30 MB GCP DMS row limit
	}
	if opts.TargetDialect == "" {
		opts.TargetDialect = convert.DialectPostgres
	}

	var ds catalog.DatabaseSchema
	var err error
	if opts.Schema != nil {
		ds = *opts.Schema
		if opts.Engine == "" {
			opts.Engine = ds.Engine
		}
	} else if opts.DB != nil {
		ds, err = catalog.Introspect(ctx, opts.DB, opts.Engine, opts.Database)
		if err != nil {
			return Report{}, fmt.Errorf("introspecting source for preflight: %w", err)
		}
	} else {
		return Report{}, fmt.Errorf("preflight requires either a live DB connection or a parsed schema")
	}

	rep := Report{
		SourceEngine:  opts.Engine,
		TargetDialect: string(opts.TargetDialect),
		TablesChecked: len(ds.Tables),
	}

	var fixBuf strings.Builder
	fixBuf.WriteString("-- =============================================================================\n")
	fixBuf.WriteString("-- csql-data preflight auto-generated Fix-It SQL\n")
	fixBuf.WriteString("-- Review carefully before applying to source or target database.\n")
	fixBuf.WriteString("-- =============================================================================\n\n")

	addIssue := func(iss Issue) {
		rep.Issues = append(rep.Issues, iss)
		switch iss.Severity {
		case SeverityBlocker:
			rep.Blockers++
		case SeverityWarning:
			rep.Warnings++
		default:
			rep.Infos++
		}
		if strings.TrimSpace(iss.FixSQL) != "" {
			fixBuf.WriteString("-- [" + string(iss.Severity) + "] " + iss.Code + " on " + iss.Object + "\n")
			fixBuf.WriteString(strings.TrimSpace(iss.FixSQL) + "\n\n")
		}
	}

	// 1. Live engine replication / DMS prerequisite checks
	if opts.DB != nil {
		checkEngineConfig(ctx, opts.DB, opts.Engine, addIssue)
	}

	// 2. Schema-level structural checks
	var totalApproxRows int64
	var totalAvgCols int
	for _, tbl := range ds.Tables {
		totalApproxRows += max64(tbl.ApproxRows, 1)
		totalAvgCols += len(tbl.Columns)

		// Check 2a: Missing Primary Key (heap table blocks DMS CDC & 1TB keyset sharding)
		if len(tbl.PrimaryKey) == 0 {
			addIssue(Issue{
				Code:        "MISSING_PRIMARY_KEY",
				Severity:    SeverityBlocker,
				Object:      tbl.Name,
				Message:     "Table has no PRIMARY KEY — GCP DMS skips UPDATE/DELETE CDC on PK-less tables and keyset sharding cannot split it cleanly.",
				Remediation: "Add a surrogate BIGINT IDENTITY primary key or configure REPLICA IDENTITY FULL (high WAL overhead).",
				FixSQL:      fmt.Sprintf("ALTER TABLE %s ADD COLUMN _csql_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY;", convert.QuotePGIdent(convert.NormalizeIdent(tbl.Name, false))),
			})
		}

		// Check 2b: PostgreSQL 1600-column hard limit
		if len(tbl.Columns) > 1600 {
			addIssue(Issue{
				Code:        "EXCEEDS_PG_COLUMN_LIMIT",
				Severity:    SeverityBlocker,
				Object:      tbl.Name,
				Message:     fmt.Sprintf("Table has %d columns, exceeding PostgreSQL's hard 1,600-column limit.", len(tbl.Columns)),
				Remediation: "Vertically partition sparse columns into a JSONB payload or companion 1:1 table.",
			})
		}

		// Check 2c: >63-byte PostgreSQL identifier truncation trap
		if len(tbl.Name) > 63 {
			safeTbl, _ := convert.SafePGName(tbl.Name)
			addIssue(Issue{
				Code:        "IDENTIFIER_OVER_63_BYTES",
				Severity:    SeverityWarning,
				Object:      tbl.Name,
				Message:     fmt.Sprintf("Table name is %d bytes (PostgreSQL truncates identifiers at 63 bytes, risking collisions).", len(tbl.Name)),
				Remediation: fmt.Sprintf("csql-data automatically hashes long names deterministically -> %s", safeTbl),
			})
		}

		// Check 2d: Column-level hazards (unsigned, money, zero-date defaults, XML/spatial, Spanner constraints)
		for _, col := range tbl.Columns {
			if len(col.Name) > 63 {
				safeCol, _ := convert.SafePGName(col.Name)
				addIssue(Issue{
					Code:        "COLUMN_OVER_63_BYTES",
					Severity:    SeverityWarning,
					Object:      tbl.Name + "." + col.Name,
					Message:     fmt.Sprintf("Column name is %d bytes (>63 byte PG limit).", len(col.Name)),
					Remediation: fmt.Sprintf("Auto-hashed safely to %s during conversion.", safeCol),
				})
			}
			def := strings.TrimSpace(col.DefaultExpr)
			if strings.Contains(def, "0000-00-00") {
				addIssue(Issue{
					Code:        "MYSQL_ZERO_DATE_DEFAULT",
					Severity:    SeverityBlocker,
					Object:      tbl.Name + "." + col.Name,
					Message:     fmt.Sprintf("Column default %q is invalid in PostgreSQL (rejects 0000-00-00).", def),
					Remediation: "Drop invalid default and sanitize existing rows with `csql-data migrate --sanitize`.",
					FixSQL:      fmt.Sprintf("ALTER TABLE %s ALTER COLUMN %s DROP DEFAULT;", convert.QuotePGIdent(convert.NormalizeIdent(tbl.Name, false)), convert.QuotePGIdent(convert.NormalizeIdent(col.Name, false))),
				})
			}
			rawLow := strings.ToLower(col.RawType + " " + col.DataType)
			if strings.Contains(rawLow, "geometry") || strings.Contains(rawLow, "geography") || strings.Contains(rawLow, "point") {
				addIssue(Issue{
					Code:        "SPATIAL_EXTENSION_REQUIRED",
					Severity:    SeverityWarning,
					Object:      tbl.Name + "." + col.Name,
					Message:     fmt.Sprintf("Spatial type %q requires PostGIS extension on target Cloud SQL PostgreSQL.", col.RawType),
					Remediation: "Enable PostGIS before applying DDL.",
					FixSQL:      "CREATE EXTENSION IF NOT EXISTS postgis;",
				})
			}
			if opts.TargetDialect == convert.DialectSpannerPG && col.AutoIncrement {
				addIssue(Issue{
					Code:        "SPANNER_HOTSPOT_SEQUENCE",
					Severity:    SeverityWarning,
					Object:      tbl.Name + "." + col.Name,
					Message:     "Monotonic AUTO_INCREMENT/IDENTITY primary key causes write hotspotting on Cloud Spanner PG.",
					Remediation: "Use UUIDv4 or Spanner bit-reversed positive sequence (`csql-data convert --target-dialect spanner-pg`).",
				})
			}
		}

		// 3. Live data sampling checks (NUL bytes, invalid UTF-8, zero dates, oversized rows/BLOBs)
		if opts.DB != nil {
			sampled, err := sampleTableAnomalies(ctx, opts.DB, opts.Engine, tbl, opts.SampleRows, opts.MaxRowBytes, addIssue)
			if err != nil {
				addIssue(Issue{
					Code:     "SAMPLE_QUERY_ERROR",
					Severity: SeverityInfo,
					Object:   tbl.Name,
					Message:  fmt.Sprintf("Skipped live data sample: %v", err),
				})
			} else {
				rep.RowsSampled += sampled
			}
		}
	}

	// Check 4: FK cycles
	if _, hasCycle := catalog.TopoSort(ds.Tables); hasCycle {
		addIssue(Issue{
			Code:        "FOREIGN_KEY_CYCLE",
			Severity:    SeverityWarning,
			Object:      ds.Database,
			Message:     "Circular foreign key dependency graph detected — naive row-by-row insertion will fail FK constraints.",
			Remediation: "Use csql-data's 2-phase load (pre-data tables -> bulk COPY -> post-data FKs with NOT VALID + VALIDATE).",
		})
	}

	// Estimate size, WAL, and duration
	avgRowBytes := 256.0
	if len(ds.Tables) > 0 {
		avgCols := float64(totalAvgCols) / float64(len(ds.Tables))
		avgRowBytes = 24.0 + avgCols*32.0
	}
	estBytes := float64(totalApproxRows) * avgRowBytes
	rep.EstimatedSizeMB = round2(estBytes / (1024 * 1024))
	rep.EstimatedWALMB = round2(rep.EstimatedSizeMB * 1.45) // heap + indexes + FPW
	rep.EstimatedMinutes = round2(maxFloat(0.1, rep.EstimatedSizeMB/(50.0*60.0)))

	// Compute readiness score (0..100)
	score := 100 - rep.Blockers*15 - rep.Warnings*4
	if score < 0 {
		score = 0
	}
	rep.ReadinessScore = score
	rep.FixItSQL = fixBuf.String()
	return rep, nil
}

func checkEngineConfig(ctx context.Context, db *sql.DB, engine conn.Engine, add func(Issue)) {
	switch engine {
	case conn.EnginePostgres:
		var walLevel string
		if err := db.QueryRowContext(ctx, "SHOW wal_level").Scan(&walLevel); err == nil && !strings.EqualFold(walLevel, "logical") {
			add(Issue{
				Code:        "PG_WAL_LEVEL_NOT_LOGICAL",
				Severity:    SeverityBlocker,
				Object:      "server.wal_level",
				Message:     fmt.Sprintf("PostgreSQL wal_level is %q; DMS & logical replication require 'logical'.", walLevel),
				Remediation: "Set `cloudsql.logical_decoding=on` (or `ALTER SYSTEM SET wal_level = 'logical';`) and restart.",
				FixSQL:      "ALTER SYSTEM SET wal_level = 'logical';",
			})
		}
	case conn.EngineMySQL:
		var varName, binlogFmt string
		if err := db.QueryRowContext(ctx, "SHOW VARIABLES LIKE 'binlog_format'").Scan(&varName, &binlogFmt); err == nil && !strings.EqualFold(binlogFmt, "ROW") {
			add(Issue{
				Code:        "MYSQL_BINLOG_NOT_ROW",
				Severity:    SeverityBlocker,
				Object:      "server.binlog_format",
				Message:     fmt.Sprintf("MySQL binlog_format is %q; DMS/binlog CDC requires 'ROW'.", binlogFmt),
				Remediation: "Set `binlog_format = ROW` and `binlog_row_image = FULL` in MySQL config.",
				FixSQL:      "SET GLOBAL binlog_format = 'ROW'; SET GLOBAL binlog_row_image = 'FULL';",
			})
		}
	}
}

func sampleTableAnomalies(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, limit int, maxBytes int, add func(Issue)) (int64, error) {
	if len(tbl.Columns) == 0 {
		return 0, nil
	}
	cols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		cols[i] = quotePF(engine, c.Name)
	}
	tblRef := quotePF(engine, tbl.Name)
	if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		tblRef = quotePF(engine, tbl.Schema) + "." + tblRef
	}

	var q string
	if engine == conn.EngineSQLServer {
		q = fmt.Sprintf("SELECT TOP %d %s FROM %s", limit, strings.Join(cols, ", "), tblRef)
	} else {
		q = fmt.Sprintf("SELECT %s FROM %s LIMIT %d", strings.Join(cols, ", "), tblRef, limit)
	}

	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	vals := make([]any, len(tbl.Columns))
	ptrs := make([]any, len(tbl.Columns))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	var sampled int64
	nulCols := make(map[string]int64)
	utf8Cols := make(map[string]int64)
	zeroDateCols := make(map[string]int64)
	oversizedCols := make(map[string]int64)

	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return sampled, err
		}
		sampled++
		rowBytes := 0
		for i, col := range tbl.Columns {
			v := vals[i]
			if v == nil {
				continue
			}
			var s string
			var n int
			switch x := v.(type) {
			case string:
				s = x
				n = len(x)
			case []byte:
				s = string(x)
				n = len(x)
			default:
				continue
			}
			rowBytes += n
			if n > maxBytes {
				oversizedCols[col.Name]++
			}
			if strings.ContainsRune(s, 0) {
				nulCols[col.Name]++
			}
			if !utf8.ValidString(s) {
				utf8Cols[col.Name]++
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "0000-00-00" || trimmed == "0000-00-00 00:00:00" {
				zeroDateCols[col.Name]++
			}
		}
		if rowBytes > maxBytes {
			oversizedCols["*row*"]++
		}
	}

	for col, cnt := range nulCols {
		add(Issue{
			Code:        "EMBEDDED_NUL_BYTE",
			Severity:    SeverityBlocker,
			Object:      tbl.Name + "." + col,
			Message:     fmt.Sprintf("Detected %d sampled row(s) with embedded 0x00 NUL bytes (fatal in PostgreSQL UTF-8 COPY).", cnt),
			Remediation: "Run migration/export with `--sanitize` to automatically strip NUL bytes in-flight.",
			SampleCount: cnt,
		})
	}
	for col, cnt := range utf8Cols {
		add(Issue{
			Code:        "INVALID_UTF8_BYTES",
			Severity:    SeverityBlocker,
			Object:      tbl.Name + "." + col,
			Message:     fmt.Sprintf("Detected %d sampled row(s) containing invalid UTF-8 byte sequences.", cnt),
			Remediation: "Run with `--sanitize` to repair encoding safely before PostgreSQL COPY.",
			SampleCount: cnt,
		})
	}
	for col, cnt := range zeroDateCols {
		add(Issue{
			Code:        "MYSQL_ZERO_DATE_DATA",
			Severity:    SeverityBlocker,
			Object:      tbl.Name + "." + col,
			Message:     fmt.Sprintf("Detected %d sampled row(s) with MySQL '0000-00-00' zero dates (rejected by PostgreSQL).", cnt),
			Remediation: "Run with `--sanitize` to map zero dates to SQL NULL automatically.",
			SampleCount: cnt,
		})
	}
	for col, cnt := range oversizedCols {
		add(Issue{
			Code:        "OVERSIZED_ROW_OR_BLOB",
			Severity:    SeverityWarning,
			Object:      tbl.Name + "." + col,
			Message:     fmt.Sprintf("Detected %d sampled row(s) exceeding %d bytes (exceeds GCP DMS 30 MB row cap).", cnt, maxBytes),
			Remediation: "Use `csql-data migrate --sanitize --offload-gcs gs://bucket/blobs` to externalize oversized BLOBs.",
			SampleCount: cnt,
		})
	}

	return sampled, rows.Err()
}

func quotePF(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
