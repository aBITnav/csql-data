package sandbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
)

// Meta records immutable metadata for a named agent database sandbox snapshot.
type Meta struct {
	Name          string           `json:"name"`
	CreatedAt     time.Time        `json:"createdAt"`
	Engine        conn.Engine      `json:"engine"`
	Database      string           `json:"database,omitempty"`
	SQLiteFile    string           `json:"sqliteFile,omitempty"`
	HasFileBackup bool             `json:"hasFileBackup,omitempty"`
	StateHash     string           `json:"stateHash"`
	TotalTables   int              `json:"totalTables"`
	TotalRows     int64            `json:"totalRows"`
	TableCounts   map[string]int64 `json:"tableCounts"`
	Schema        catalog.DatabaseSchema `json:"schema"`
}

// SnapshotOptions configures taking a pre-action database checkpoint.
type SnapshotOptions struct {
	DB         *sql.DB
	Engine     conn.Engine
	Database   string
	SQLiteFile string // optional file path for instant byte-for-byte SQLite snapshot/restore
	StoreDir   string // base directory for snapshots (default ".csql-sandboxes")
	Name       string
}

// TableData holds deterministic logical rows for diffing and cross-engine restore.
type TableData struct {
	Name       string           `json:"name"`
	Columns    []string         `json:"columns"`
	PrimaryKey []string         `json:"primaryKey,omitempty"`
	Rows       []map[string]any `json:"rows"`
}

// RowChange captures field-level before/after mutations for compact agent diffing.
type RowChange struct {
	Key    string                 `json:"key"`
	Fields map[string][2]any      `json:"fields"` // column -> [before, after]
}

// TableDiff summarizes structural and row-level changes for one table.
type TableDiff struct {
	Table          string           `json:"table"`
	ColumnsAdded   []string         `json:"columnsAdded,omitempty"`
	ColumnsDropped []string         `json:"columnsDropped,omitempty"`
	InsertedCount  int              `json:"insertedCount"`
	DeletedCount   int              `json:"deletedCount"`
	UpdatedCount   int              `json:"updatedCount"`
	InsertedSample []map[string]any `json:"insertedSample,omitempty"`
	DeletedSample  []map[string]any `json:"deletedSample,omitempty"`
	UpdatedSample  []RowChange      `json:"updatedSample,omitempty"`
}

// DiffReport is a compact, token-efficient structural + row delta between a snapshot and live DB.
type DiffReport struct {
	SnapshotName  string      `json:"snapshotName"`
	BaselineHash  string      `json:"baselineHash"`
	CurrentHash   string      `json:"currentHash"`
	Identical     bool        `json:"identical"`
	TablesAdded   []string    `json:"tablesAdded,omitempty"`
	TablesDropped []string    `json:"tablesDropped,omitempty"`
	TableDiffs    []TableDiff `json:"tableDiffs,omitempty"`
}

// RestoreReport summarizes one-call rollback back to a named snapshot.
type RestoreReport struct {
	SnapshotName string  `json:"snapshotName"`
	Mode         string  `json:"mode"` // "sqlite_file_swap" or "transactional_sql_replay"
	RestoredRows int64   `json:"restoredRows"`
	StateHash    string  `json:"stateHash"`
	DurationSec  float64 `json:"durationSeconds"`
}

// Snapshot captures a named pre-action checkpoint (both canonical logical tables + optional atomic SQLite file copy).
func Snapshot(ctx context.Context, opts SnapshotOptions) (Meta, error) {
	if opts.StoreDir == "" {
		opts.StoreDir = ".csql-sandboxes"
	}
	name := sanitizeSnapName(opts.Name)
	if name == "" {
		name = fmt.Sprintf("snap_%d", time.Now().UTC().Unix())
	}
	snapDir := filepath.Join(opts.StoreDir, name)
	tablesDir := filepath.Join(snapDir, "tables")
	if err := os.MkdirAll(tablesDir, 0o755); err != nil {
		return Meta{}, fmt.Errorf("creating snapshot directory: %w", err)
	}

	ds, tables, stateHash, err := captureLogicalState(ctx, opts.DB, opts.Engine, opts.Database)
	if err != nil {
		return Meta{}, err
	}

	meta := Meta{
		Name:        name,
		CreatedAt:   time.Now().UTC(),
		Engine:      opts.Engine,
		Database:    opts.Database,
		SQLiteFile:  opts.SQLiteFile,
		StateHash:   stateHash,
		TotalTables: len(tables),
		TableCounts: make(map[string]int64, len(tables)),
		Schema:      ds,
	}

	for _, td := range tables {
		meta.TableCounts[td.Name] = int64(len(td.Rows))
		meta.TotalRows += int64(len(td.Rows))
		raw, err := json.Marshal(td)
		if err != nil {
			return Meta{}, err
		}
		if err := os.WriteFile(filepath.Join(tablesDir, td.Name+".json"), raw, 0o644); err != nil {
			return Meta{}, err
		}
	}

	// If SQLite backed by a real disk file, flush WAL and take an atomic byte-for-byte backup too.
	if opts.Engine == conn.EngineSQLite && opts.SQLiteFile != "" && opts.SQLiteFile != ":memory:" {
		_, _ = opts.DB.ExecContext(ctx, "PRAGMA wal_checkpoint(FULL);")
		if err := copyFile(opts.SQLiteFile, filepath.Join(snapDir, "db.sqlite.bak")); err == nil {
			meta.HasFileBackup = true
		}
	}

	rawMeta, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return Meta{}, err
	}
	if err := os.WriteFile(filepath.Join(snapDir, "meta.json"), append(rawMeta, '\n'), 0o644); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

// Diff computes a compact, agent-friendly schema and row-level delta between a saved snapshot and the live DB.
func Diff(ctx context.Context, db *sql.DB, engine conn.Engine, database, storeDir, name string, maxSample int) (DiffReport, error) {
	if storeDir == "" {
		storeDir = ".csql-sandboxes"
	}
	if maxSample <= 0 {
		maxSample = 20
	}
	meta, baseTables, err := loadSnapshot(storeDir, name)
	if err != nil {
		return DiffReport{}, err
	}
	_, curTables, curHash, err := captureLogicalState(ctx, db, engine, database)
	if err != nil {
		return DiffReport{}, err
	}

	rep := DiffReport{
		SnapshotName: meta.Name,
		BaselineHash: meta.StateHash,
		CurrentHash:  curHash,
		Identical:    meta.StateHash == curHash,
	}
	if rep.Identical {
		return rep, nil
	}

	baseMap := make(map[string]TableData, len(baseTables))
	for _, t := range baseTables {
		baseMap[t.Name] = t
	}
	curMap := make(map[string]TableData, len(curTables))
	for _, t := range curTables {
		curMap[t.Name] = t
	}

	for name := range curMap {
		if _, ok := baseMap[name]; !ok {
			rep.TablesAdded = append(rep.TablesAdded, name)
		}
	}
	for name := range baseMap {
		if _, ok := curMap[name]; !ok {
			rep.TablesDropped = append(rep.TablesDropped, name)
		}
	}
	sort.Strings(rep.TablesAdded)
	sort.Strings(rep.TablesDropped)

	// Compare common tables
	var common []string
	for name := range baseMap {
		if _, ok := curMap[name]; ok {
			common = append(common, name)
		}
	}
	sort.Strings(common)

	for _, tname := range common {
		td := diffTable(baseMap[tname], curMap[tname], maxSample)
		if len(td.ColumnsAdded) > 0 || len(td.ColumnsDropped) > 0 || td.InsertedCount > 0 || td.DeletedCount > 0 || td.UpdatedCount > 0 {
			rep.TableDiffs = append(rep.TableDiffs, td)
		}
	}
	return rep, nil
}

// Restore rolls back a database to a previously taken snapshot.
// For disk-backed SQLite snapshots with a file backup, pass sqliteFile so the file is atomically swapped;
// otherwise performs a transactional FK-ordered logical delete + re-insert restore.
func Restore(ctx context.Context, db *sql.DB, engine conn.Engine, storeDir, name, sqliteFile string) (RestoreReport, error) {
	if storeDir == "" {
		storeDir = ".csql-sandboxes"
	}
	start := time.Now()
	meta, baseTables, err := loadSnapshot(storeDir, name)
	if err != nil {
		return RestoreReport{}, err
	}

	snapDir := filepath.Join(storeDir, meta.Name)
	bakPath := filepath.Join(snapDir, "db.sqlite.bak")
	targetFile := sqliteFile
	if targetFile == "" {
		targetFile = meta.SQLiteFile
	}

	// Fast path: atomic SQLite file restore when caller provides file path (and DB handle is closed/re-opened or file-backed)
	if engine == conn.EngineSQLite && meta.HasFileBackup && targetFile != "" && targetFile != ":memory:" && db == nil {
		if err := copyFile(bakPath, targetFile); err != nil {
			return RestoreReport{}, fmt.Errorf("restoring sqlite snapshot file: %w", err)
		}
		_ = os.Remove(targetFile + "-wal")
		_ = os.Remove(targetFile + "-shm")
		return RestoreReport{
			SnapshotName: meta.Name,
			Mode:         "sqlite_file_swap",
			RestoredRows: meta.TotalRows,
			StateHash:    meta.StateHash,
			DurationSec:  round3(time.Since(start).Seconds()),
		}, nil
	}

	if db == nil {
		return RestoreReport{}, fmt.Errorf("database handle is required for transactional SQL restore")
	}

	// Transactional logical restore: delete children first (reverse FK order), then insert parents first!
	sortedSchema, _ := catalog.TopoSort(meta.Schema.Tables)
	byName := make(map[string]TableData, len(baseTables))
	for _, td := range baseTables {
		byName[td.Name] = td
	}

	// Introspect live schema BEFORE opening write transaction (avoids nested lock contention on SQLite).
	curSchema, curSchemaErr := catalog.Introspect(ctx, db, engine, meta.Database)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return RestoreReport{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if engine == conn.EngineSQLite {
		_, _ = tx.ExecContext(ctx, "PRAGMA foreign_keys = OFF;")
	}

	// 0. Revert any DDL additions (new tables or added columns) created after the snapshot
	if curSchemaErr == nil {
		baseTableCols := make(map[string]map[string]bool, len(meta.Schema.Tables))
		for _, bt := range meta.Schema.Tables {
			cm := make(map[string]bool, len(bt.Columns))
			for _, c := range bt.Columns {
				cm[strings.ToLower(c.Name)] = true
			}
			baseTableCols[strings.ToLower(bt.Name)] = cm
		}
		for _, ct := range curSchema.Tables {
			if strings.HasPrefix(ct.Name, "_csql_") || strings.HasPrefix(ct.Name, "sqlite_") {
				continue
			}
			baseCols, existed := baseTableCols[strings.ToLower(ct.Name)]
			if !existed {
				_, _ = tx.ExecContext(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", quoteSB(engine, ct.Name)))
				continue
			}
			for _, cc := range ct.Columns {
				if !baseCols[strings.ToLower(cc.Name)] {
					_, _ = tx.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s",
						quoteSB(engine, ct.Name), quoteSB(engine, cc.Name)))
				}
			}
		}
	}

	// 1. Delete in reverse topological order
	for i := len(sortedSchema) - 1; i >= 0; i-- {
		tbl := sortedSchema[i]
		q := fmt.Sprintf("DELETE FROM %s", quoteSB(engine, tbl.Name))
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return RestoreReport{}, fmt.Errorf("clearing table %s during restore: %w", tbl.Name, err)
		}
	}

	// 2. Re-insert in topological order
	var restored int64
	for _, tbl := range sortedSchema {
		td, ok := byName[tbl.Name]
		if !ok || len(td.Rows) == 0 || len(td.Columns) == 0 {
			continue
		}
		cols := make([]string, len(td.Columns))
		phs := make([]string, len(td.Columns))
		for i, c := range td.Columns {
			cols[i] = quoteSB(engine, c)
			if engine == conn.EnginePostgres {
				phs[i] = fmt.Sprintf("$%d", i+1)
			} else if engine == conn.EngineSQLServer {
				phs[i] = fmt.Sprintf("@p%d", i+1)
			} else {
				phs[i] = "?"
			}
		}
		stmtSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			quoteSB(engine, td.Name), strings.Join(cols, ", "), strings.Join(phs, ", "))
		stmt, err := tx.PrepareContext(ctx, stmtSQL)
		if err != nil {
			return RestoreReport{}, fmt.Errorf("preparing restore insert for %s: %w", td.Name, err)
		}
		args := make([]any, len(td.Columns))
		for _, row := range td.Rows {
			for i, c := range td.Columns {
				args[i] = row[c]
			}
			if _, err := stmt.ExecContext(ctx, args...); err != nil {
				_ = stmt.Close()
				return RestoreReport{}, fmt.Errorf("restoring row into %s: %w", td.Name, err)
			}
			restored++
		}
		_ = stmt.Close()
	}

	if engine == conn.EngineSQLite {
		_, _ = tx.ExecContext(ctx, "PRAGMA foreign_keys = ON;")
	}
	if err := tx.Commit(); err != nil {
		return RestoreReport{}, err
	}

	return RestoreReport{
		SnapshotName: meta.Name,
		Mode:         "transactional_sql_replay",
		RestoredRows: restored,
		StateHash:    meta.StateHash,
		DurationSec:  round3(time.Since(start).Seconds()),
	}, nil
}

// List returns all saved snapshots in storeDir sorted newest-first.
func List(storeDir string) ([]Meta, error) {
	if storeDir == "" {
		storeDir = ".csql-sandboxes"
	}
	entries, err := os.ReadDir(storeDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var metas []Meta
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(storeDir, e.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var m Meta
		if json.Unmarshal(raw, &m) == nil {
			metas = append(metas, m)
		}
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].CreatedAt.After(metas[j].CreatedAt) })
	return metas, nil
}

func loadSnapshot(storeDir, name string) (Meta, []TableData, error) {
	snapName := sanitizeSnapName(name)
	snapDir := filepath.Join(storeDir, snapName)
	rawMeta, err := os.ReadFile(filepath.Join(snapDir, "meta.json"))
	if err != nil {
		return Meta{}, nil, fmt.Errorf("snapshot %q not found in %s: %w", name, storeDir, err)
	}
	var meta Meta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		return Meta{}, nil, err
	}
	entries, err := os.ReadDir(filepath.Join(snapDir, "tables"))
	if err != nil {
		return Meta{}, nil, err
	}
	var tables []TableData
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(snapDir, "tables", e.Name()))
		if err != nil {
			return Meta{}, nil, err
		}
		var td TableData
		if err := json.Unmarshal(b, &td); err != nil {
			return Meta{}, nil, err
		}
		tables = append(tables, td)
	}
	sort.Slice(tables, func(i, j int) bool { return tables[i].Name < tables[j].Name })
	return meta, tables, nil
}

func captureLogicalState(ctx context.Context, db *sql.DB, engine conn.Engine, database string) (catalog.DatabaseSchema, []TableData, string, error) {
	ds, err := catalog.Introspect(ctx, db, engine, database)
	if err != nil {
		return catalog.DatabaseSchema{}, nil, "", fmt.Errorf("introspecting DB for sandbox: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)
	ds.Tables = sorted

	// Deterministic sort by name for state hashing
	byName := append([]catalog.Table(nil), sorted...)
	sort.Slice(byName, func(i, j int) bool { return byName[i].Name < byName[j].Name })

	hasher := sha256.New()
	var result []TableData

	for _, tbl := range byName {
		// Skip internal sqlite or csql CDC bookkeeping tables
		if strings.HasPrefix(tbl.Name, "sqlite_") || strings.HasPrefix(tbl.Name, "_csql_") {
			continue
		}
		colNames := make([]string, len(tbl.Columns))
		quotedCols := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			colNames[i] = c.Name
			quotedCols[i] = quoteSB(engine, c.Name)
		}
		tblRef := quoteSB(engine, tbl.Name)
		if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
			tblRef = quoteSB(engine, tbl.Schema) + "." + tblRef
		}
		q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(quotedCols, ", "), tblRef)
		if len(tbl.PrimaryKey) > 0 {
			orderCols := make([]string, len(tbl.PrimaryKey))
			for i, pk := range tbl.PrimaryKey {
				orderCols[i] = quoteSB(engine, pk)
			}
			q += " ORDER BY " + strings.Join(orderCols, ", ")
		}

		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return ds, nil, "", fmt.Errorf("reading table %s: %w", tbl.Name, err)
		}
		vals := make([]any, len(tbl.Columns))
		ptrs := make([]any, len(tbl.Columns))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		var rowList []map[string]any
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				return ds, nil, "", err
			}
			obj := make(map[string]any, len(tbl.Columns))
			for i, c := range colNames {
				v := vals[i]
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				obj[c] = v
			}
			rowList = append(rowList, obj)
		}
		_ = rows.Close()

		// Canonical row ordering even when table lacks PK
		if len(tbl.PrimaryKey) == 0 && len(rowList) > 1 {
			sort.Slice(rowList, func(i, j int) bool {
				bi, _ := json.Marshal(rowList[i])
				bj, _ := json.Marshal(rowList[j])
				return string(bi) < string(bj)
			})
		}

		td := TableData{
			Name:       tbl.Name,
			Columns:    colNames,
			PrimaryKey: tbl.PrimaryKey,
			Rows:       rowList,
		}
		result = append(result, td)
		raw, _ := json.Marshal(td)
		hasher.Write([]byte(tbl.Name + ":"))
		hasher.Write(raw)
		hasher.Write([]byte("\n"))
	}

	return ds, result, hex.EncodeToString(hasher.Sum(nil)), nil
}

func diffTable(base, cur TableData, maxSample int) TableDiff {
	td := TableDiff{Table: base.Name}

	baseCols := make(map[string]bool, len(base.Columns))
	for _, c := range base.Columns {
		baseCols[c] = true
	}
	curCols := make(map[string]bool, len(cur.Columns))
	for _, c := range cur.Columns {
		curCols[c] = true
		if !baseCols[c] {
			td.ColumnsAdded = append(td.ColumnsAdded, c)
		}
	}
	for _, c := range base.Columns {
		if !curCols[c] {
			td.ColumnsDropped = append(td.ColumnsDropped, c)
		}
	}

	pkCols := base.PrimaryKey
	if len(pkCols) == 0 {
		pkCols = cur.PrimaryKey
	}

	rowKey := func(r map[string]any, idx int) string {
		if len(pkCols) > 0 {
			parts := make([]string, len(pkCols))
			for i, k := range pkCols {
				parts[i] = fmt.Sprintf("%v", normalizeNum(r[k]))
			}
			return strings.Join(parts, "|")
		}
		b, _ := json.Marshal(r)
		return fmt.Sprintf("row_%d:%s", idx, string(b))
	}

	baseByKey := make(map[string]map[string]any, len(base.Rows))
	for i, r := range base.Rows {
		baseByKey[rowKey(r, i)] = r
	}
	curByKey := make(map[string]map[string]any, len(cur.Rows))
	for i, r := range cur.Rows {
		curByKey[rowKey(r, i)] = r
	}

	for k, cr := range curByKey {
		br, existed := baseByKey[k]
		if !existed {
			td.InsertedCount++
			if len(td.InsertedSample) < maxSample {
				td.InsertedSample = append(td.InsertedSample, cr)
			}
			continue
		}
		changed := make(map[string][2]any)
		for _, col := range cur.Columns {
			bv := normalizeNum(br[col])
			cv := normalizeNum(cr[col])
			if fmt.Sprintf("%v", bv) != fmt.Sprintf("%v", cv) {
				changed[col] = [2]any{bv, cv}
			}
		}
		if len(changed) > 0 {
			td.UpdatedCount++
			if len(td.UpdatedSample) < maxSample {
				td.UpdatedSample = append(td.UpdatedSample, RowChange{Key: k, Fields: changed})
			}
		}
	}

	for k, br := range baseByKey {
		if _, exists := curByKey[k]; !exists {
			td.DeletedCount++
			if len(td.DeletedSample) < maxSample {
				td.DeletedSample = append(td.DeletedSample, br)
			}
		}
	}
	return td
}

func normalizeNum(v any) any {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return int64(f)
	}
	return v
}

func sanitizeSnapName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func quoteSB(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

func round3(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}
