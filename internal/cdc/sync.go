package cdc

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

// Position tracks the durable CDC replication cursor across runs (works for watermark polling,
// MySQL binlog file/offset metadata, and SQL Server LSNs).
type Position struct {
	Table         string            `json:"table"`
	WatermarkCol  string            `json:"watermarkCol"`
	LastWatermark string            `json:"lastWatermark,omitempty"`
	BinlogFile    string            `json:"binlogFile,omitempty"`
	BinlogPos     uint64            `json:"binlogPos,omitempty"`
	MSSQLlsn      string            `json:"mssqlLsn,omitempty"`
	UpdatedAt     time.Time         `json:"updatedAt"`
	Tables        map[string]string `json:"tables,omitempty"` // table -> last watermark value
}

// SyncOptions configures incremental CDC delta synchronization from source -> target.
type SyncOptions struct {
	SourceDB     *sql.DB
	SourceEng    conn.Engine
	SourceName   string
	TargetDB     *sql.DB
	TargetEng    conn.Engine
	ConvertOpts  convert.Options
	WatermarkCol string        // e.g. "updated_at" or monotonic PK "id"
	StateFile    string        // durable CDC cursor JSON file
	PollInterval time.Duration // used when Continuous is true
	Continuous   bool
	MaxCycles    int // >0 bounds continuous polling for testing / cron sync
	BatchSize    int
}

// SyncReport captures incremental delta rows applied, lag, and updated CDC cursor positions.
type SyncReport struct {
	Cycles        int               `json:"cycles"`
	EventsApplied int64             `json:"eventsApplied"`
	TablesSynced  int               `json:"tablesSynced"`
	Positions     map[string]string `json:"positions"`
	DurationSec   float64           `json:"durationSeconds"`
}

// Run executes incremental watermark-based CDC delta synchronization from source to target
// using idempotent `INSERT ... ON CONFLICT (...) DO UPDATE SET ...` upserts.
func Run(ctx context.Context, opts SyncOptions) (SyncReport, error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 1000
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}

	ds, err := catalog.Introspect(ctx, opts.SourceDB, opts.SourceEng, opts.SourceName)
	if err != nil {
		return SyncReport{}, fmt.Errorf("introspecting source for CDC sync: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)

	pos := loadPosition(opts.StateFile)
	start := time.Now()
	rep := SyncReport{Positions: make(map[string]string)}

	runCycle := func() error {
		rep.Cycles++
		syncedTables := 0
		for _, tbl := range sorted {
			wmCol := pickWatermarkCol(tbl, opts.WatermarkCol)
			if wmCol == "" || len(tbl.PrimaryKey) == 0 {
				continue
			}
			syncedTables++
			lastWM := pos.Tables[tbl.Name]
			n, newWM, err := syncTableDelta(ctx, opts, tbl, wmCol, lastWM)
			if err != nil {
				return fmt.Errorf("syncing delta for table %s: %w", tbl.Name, err)
			}
			rep.EventsApplied += n
			if newWM != "" {
				pos.Tables[tbl.Name] = newWM
			}
			rep.Positions[tbl.Name] = pos.Tables[tbl.Name]
		}
		rep.TablesSynced = syncedTables
		pos.UpdatedAt = time.Now().UTC()
		return savePosition(opts.StateFile, pos)
	}

	if err := runCycle(); err != nil {
		return rep, err
	}

	if opts.Continuous {
		ticker := time.NewTicker(opts.PollInterval)
		defer ticker.Stop()
		for {
			if opts.MaxCycles > 0 && rep.Cycles >= opts.MaxCycles {
				break
			}
			select {
			case <-ctx.Done():
				goto done
			case <-ticker.C:
				if err := runCycle(); err != nil {
					return rep, err
				}
			}
		}
	}

done:
	rep.DurationSec = float64(int64(time.Since(start).Seconds()*100+0.5)) / 100
	return rep, nil
}

func syncTableDelta(ctx context.Context, opts SyncOptions, tbl catalog.Table, wmCol, lastWM string) (int64, string, error) {
	colExprs := make([]string, len(tbl.Columns))
	wmIdx := -1
	for i, c := range tbl.Columns {
		colExprs[i] = quoteCDC(opts.SourceEng, c.Name)
		if strings.EqualFold(c.Name, wmCol) {
			wmIdx = i
		}
	}
	tblRef := quoteCDC(opts.SourceEng, tbl.Name)
	if tbl.Schema != "" && opts.SourceEng != conn.EngineMySQL && opts.SourceEng != conn.EngineSQLite {
		tblRef = quoteCDC(opts.SourceEng, tbl.Schema) + "." + tblRef
	}

	var (
		q    string
		args []any
	)
	if lastWM != "" {
		ph := "?"
		if opts.SourceEng == conn.EnginePostgres {
			ph = "$1"
		} else if opts.SourceEng == conn.EngineSQLServer {
			ph = "@p1"
		}
		q = fmt.Sprintf("SELECT %s FROM %s WHERE %s > %s ORDER BY %s ASC",
			strings.Join(colExprs, ", "), tblRef, quoteCDC(opts.SourceEng, wmCol), ph, quoteCDC(opts.SourceEng, wmCol))
		args = append(args, lastWM)
	} else {
		q = fmt.Sprintf("SELECT %s FROM %s ORDER BY %s ASC",
			strings.Join(colExprs, ", "), tblRef, quoteCDC(opts.SourceEng, wmCol))
	}

	rows, err := opts.SourceDB.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, lastWM, err
	}
	defer rows.Close()

	normalize := opts.TargetEng == conn.EnginePostgres && opts.SourceEng != conn.EnginePostgres
	tgtCols := make([]string, len(tbl.Columns))
	qTgtCols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		name := c.Name
		if normalize {
			name = convert.NormalizeIdent(name, opts.ConvertOpts.PreserveSourceCase)
		}
		tgtCols[i] = name
		qTgtCols[i] = quoteCDC(opts.TargetEng, name)
	}
	pkCols := make([]string, len(tbl.PrimaryKey))
	for i, pk := range tbl.PrimaryKey {
		name := pk
		if normalize {
			name = convert.NormalizeIdent(name, opts.ConvertOpts.PreserveSourceCase)
		}
		pkCols[i] = quoteCDC(opts.TargetEng, name)
	}

	tgtTbl := tbl.Name
	if normalize {
		tgtTbl = convert.NormalizeIdent(tgtTbl, opts.ConvertOpts.PreserveSourceCase)
	}
	tgtRef := quoteCDC(opts.TargetEng, tgtTbl)
	if opts.TargetEng == conn.EnginePostgres {
		sch := opts.ConvertOpts.TargetSchema
		if sch == "" {
			sch = "public"
		}
		tgtRef = quoteCDC(opts.TargetEng, sch) + "." + tgtRef
	}

	phs := make([]string, len(tgtCols))
	updates := make([]string, len(tgtCols))
	for i := range tgtCols {
		if opts.TargetEng == conn.EnginePostgres {
			phs[i] = fmt.Sprintf("$%d", i+1)
		} else {
			phs[i] = "?"
		}
		updates[i] = fmt.Sprintf("%s = excluded.%s", qTgtCols[i], qTgtCols[i])
	}
	upsertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO UPDATE SET %s",
		tgtRef, strings.Join(qTgtCols, ", "), strings.Join(phs, ", "), strings.Join(pkCols, ", "), strings.Join(updates, ", "))

	rawVals := make([]any, len(tbl.Columns))
	scanArgs := make([]any, len(tbl.Columns))
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	tx, err := opts.TargetDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, lastWM, err
	}
	defer func() { _ = tx.Rollback() }()

	var applied int64
	highWM := lastWM
	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			return applied, highWM, err
		}
		execArgs := make([]any, len(tbl.Columns))
		for i, v := range rawVals {
			if b, ok := v.([]byte); ok {
				cp := make([]byte, len(b))
				copy(cp, b)
				v = cp
			}
			if opts.TargetEng == conn.EnginePostgres {
				v = convert.SanitizeValue(opts.SourceEng, tbl.Columns[i], v, opts.ConvertOpts)
			}
			execArgs[i] = v
		}
		if _, err := tx.ExecContext(ctx, upsertSQL, execArgs...); err != nil {
			return applied, highWM, err
		}
		applied++
		if wmIdx >= 0 && rawVals[wmIdx] != nil {
			if ts, ok := rawVals[wmIdx].(time.Time); ok {
				highWM = ts.UTC().Format(time.RFC3339Nano)
			} else {
				highWM = fmt.Sprintf("%v", rawVals[wmIdx])
			}
		}
	}
	if err := rows.Err(); err != nil {
		return applied, highWM, err
	}
	if err := tx.Commit(); err != nil {
		return applied, highWM, err
	}
	return applied, highWM, nil
}

func pickWatermarkCol(tbl catalog.Table, explicit string) string {
	if explicit != "" {
		for _, c := range tbl.Columns {
			if strings.EqualFold(c.Name, explicit) {
				return c.Name
			}
		}
	}
	for _, cand := range []string{"updated_at", "modified_at", "posted_at", "created_at"} {
		for _, c := range tbl.Columns {
			if strings.EqualFold(c.Name, cand) {
				return c.Name
			}
		}
	}
	if len(tbl.PrimaryKey) == 1 {
		return tbl.PrimaryKey[0]
	}
	return ""
}

func loadPosition(path string) Position {
	p := Position{Tables: make(map[string]string)}
	if path == "" {
		return p
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return p
	}
	_ = json.Unmarshal(raw, &p)
	if p.Tables == nil {
		p.Tables = make(map[string]string)
	}
	return p
}

func savePosition(path string, pos Position) error {
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(pos, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

func quoteCDC(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}
