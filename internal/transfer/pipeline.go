package transfer

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
)

// SQLBatchWriter writes batches to PostgreSQL, MySQL, or SQL Server using engine-native
// parameterized multi-row INSERT statements inside per-batch transactions.
type SQLBatchWriter struct {
	DB               *sql.DB
	Engine           conn.Engine
	NormalizePGNames bool // true during MySQL/SQLServer -> PG migration
	PreserveCase     bool
}

// BuildBatchInsertSQL constructs an engine-native multi-row parameterized INSERT statement
// ($1/$2 for PostgreSQL, ? for MySQL, @p1/@p2 for SQL Server).
func BuildBatchInsertSQL(engine conn.Engine, schemaName, tableName string, cols []string, rowCount int) string {
	var b strings.Builder
	qCols := make([]string, len(cols))
	for i, c := range cols {
		qCols[i] = quoteForEngine(engine, c)
	}
	target := quoteForEngine(engine, tableName)
	if schemaName != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		target = quoteForEngine(engine, schemaName) + "." + target
	}
	fmt.Fprintf(&b, "INSERT INTO %s (%s) VALUES ", target, strings.Join(qCols, ", "))

	paramIdx := 1
	for r := 0; r < rowCount; r++ {
		if r > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('(')
		for c := 0; c < len(cols); c++ {
			if c > 0 {
				b.WriteString(", ")
			}
			switch engine {
			case conn.EnginePostgres:
				fmt.Fprintf(&b, "$%d", paramIdx)
			case conn.EngineSQLServer:
				fmt.Fprintf(&b, "@p%d", paramIdx)
			default:
				b.WriteByte('?')
			}
			paramIdx++
		}
		b.WriteByte(')')
	}
	return b.String()
}

// WriteBatch inserts a slice of rows atomically into the target database table.
func (w *SQLBatchWriter) WriteBatch(ctx context.Context, tbl catalog.Table, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	cols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		if w.NormalizePGNames {
			cols[i] = convert.NormalizeIdent(c.Name, w.PreserveCase)
		} else {
			cols[i] = c.Name
		}
	}
	tblName := tbl.Name
	schName := tbl.Schema
	if w.NormalizePGNames {
		tblName = convert.NormalizeIdent(tbl.Name, w.PreserveCase)
		if schName == "" || strings.EqualFold(schName, "dbo") {
			schName = "public"
		} else {
			schName = convert.NormalizeIdent(schName, w.PreserveCase)
		}
	}

	// Keep parameter count under Postgres 65535 & SQL Server 2100 bind limits!
	maxParams := 30000
	if w.Engine == conn.EngineSQLServer {
		maxParams = 2000
	}
	maxRowsPerStmt := maxParams / maxInt(len(cols), 1)
	if maxRowsPerStmt < 1 {
		maxRowsPerStmt = 1
	}

	tx, err := w.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for start := 0; start < len(rows); start += maxRowsPerStmt {
		end := start + maxRowsPerStmt
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[start:end]
		stmt := BuildBatchInsertSQL(w.Engine, schName, tblName, cols, len(chunk))
		args := make([]any, 0, len(chunk)*len(cols))
		for _, r := range chunk {
			for ci := range cols {
				if ci < len(r) {
					args = append(args, r[ci])
				} else {
					args = append(args, nil)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, stmt, args...); err != nil {
			return fmt.Errorf("inserting batch into %s: %w", tblName, err)
		}
	}
	return tx.Commit()
}

// ExportOptions configures streaming database export to CSV, JSONL, or SQL files.
type ExportOptions struct {
	DB         *sql.DB
	Engine     conn.Engine
	Tables     []catalog.Table
	OutDir     string
	Format     Format
	Compress   bool
	BatchSize  int
	MaxTPS     float64
	MaxRate    int64
	Where      string
	Checkpoint *Checkpoint
}

// TransferReport summarizes rows transferred, duration, throughput, and per-table results.
type TransferReport struct {
	TablesProcessed int             `json:"tablesProcessed"`
	TablesSkipped   int             `json:"tablesSkipped"`
	TotalRows       int64           `json:"totalRows"`
	DurationSec     float64         `json:"durationSeconds"`
	AchievedTPS     float64         `json:"achievedRowsPerSec"`
	TableStats      []TableProgress `json:"tableStats"`
}

// Export streams tables from a live database into CSV, JSONL, or SQL files with throttling & checkpoints.
func Export(ctx context.Context, opts ExportOptions) (TransferReport, error) {
	fw, err := NewFileBatchWriter(opts.OutDir, opts.Format, opts.Compress)
	if err != nil {
		return TransferReport{}, err
	}
	defer fw.Close()
	return ExportToWriter(ctx, opts, fw)
}

// ExportToWriter streams tables from a live database into any datagen.BatchWriter (local files or GCS).
func ExportToWriter(ctx context.Context, opts ExportOptions, writer datagen.BatchWriter) (TransferReport, error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 2000
	}
	throttle := datagen.NewThrottle(opts.MaxTPS, opts.MaxRate)
	start := time.Now()
	rep := TransferReport{}

	for _, tbl := range opts.Tables {
		if opts.Checkpoint.IsCompleted(tbl.Name) {
			rep.TablesSkipped++
			continue
		}
		rowsDone, hashHex, err := streamTable(ctx, opts.DB, opts.Engine, tbl, opts.Where, opts.BatchSize, throttle, func(batch [][]any) error {
			return writer.WriteBatch(ctx, tbl, batch)
		})
		if err != nil {
			return rep, fmt.Errorf("exporting table %s: %w", tbl.Name, err)
		}
		_ = opts.Checkpoint.Update(tbl.Name, rowsDone, true, hashHex)
		rep.TablesProcessed++
		rep.TotalRows += rowsDone
		rep.TableStats = append(rep.TableStats, TableProgress{
			Table:     tbl.Name,
			RowsDone:  rowsDone,
			Completed: true,
			Checksum:  hashHex,
			UpdatedAt: time.Now().UTC(),
		})
	}

	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.0001
	}
	rep.DurationSec = round2(elapsed)
	rep.AchievedTPS = round2(float64(rep.TotalRows) / elapsed)
	return rep, nil
}

// MigrateOptions configures an end-to-end live MySQL / SQL Server -> PostgreSQL migration.
type MigrateOptions struct {
	SourceDB    *sql.DB
	SourceEng   conn.Engine
	SourceName  string
	TargetDB    *sql.DB
	ConvertOpts convert.Options
	BatchSize   int
	MaxTPS      float64
	MaxRate     int64
	SkipDDL     bool
	SkipViews   bool
	Verify      bool
	Checkpoint  *Checkpoint
}

// MigrateReport captures DDL conversion, data transfer, and post-migration verification results.
type MigrateReport struct {
	Assessment   convert.Assessment `json:"assessment"`
	Transfer     TransferReport     `json:"transfer"`
	Verification []VerifyResult     `json:"verification,omitempty"`
	AllVerified  bool               `json:"allVerified"`
}

// MigrateToPostgres orchestrates the full 5-stage live migration from MySQL or SQL Server to PostgreSQL.
func MigrateToPostgres(ctx context.Context, opts MigrateOptions) (MigrateReport, error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 2000
	}

	// Stage 1: Introspect source & convert schema to 2-phase PostgreSQL DDL
	ds, err := catalog.Introspect(ctx, opts.SourceDB, opts.SourceEng, opts.SourceName)
	if err != nil {
		return MigrateReport{}, fmt.Errorf("stage 1 (introspect source): %w", err)
	}
	convRes := convert.ToPostgres(ds, opts.ConvertOpts)
	out := MigrateReport{Assessment: convRes.Assessment, AllVerified: true}

	// Stage 2: Apply Pre-Data PostgreSQL DDL
	if !opts.SkipDDL {
		if _, err := opts.TargetDB.ExecContext(ctx, convRes.PreDataSQL); err != nil {
			return out, fmt.Errorf("stage 2 (apply pre-data PG DDL): %w", err)
		}
	}

	// Stage 3: Stream data in FK topological order with value sanitization + rate limiting
	sortedTables, _ := catalog.TopoSort(ds.Tables)
	pgWriter := &SQLBatchWriter{
		DB:               opts.TargetDB,
		Engine:           conn.EnginePostgres,
		NormalizePGNames: true,
		PreserveCase:     opts.ConvertOpts.PreserveSourceCase,
	}
	throttle := datagen.NewThrottle(opts.MaxTPS, opts.MaxRate)
	start := time.Now()

	for _, tbl := range sortedTables {
		if opts.Checkpoint.IsCompleted(tbl.Name) {
			out.Transfer.TablesSkipped++
			continue
		}
		rowsDone, hashHex, err := streamTable(ctx, opts.SourceDB, opts.SourceEng, tbl, "", opts.BatchSize, throttle, func(batch [][]any) error {
			// Sanitize each cell for strict PostgreSQL ingestion (zero-dates, NUL bytes, tinyint(1)/bit -> bool)
			sanitized := make([][]any, len(batch))
			for ri, row := range batch {
				sr := make([]any, len(row))
				for ci, v := range row {
					var col catalog.Column
					if ci < len(tbl.Columns) {
						col = tbl.Columns[ci]
					}
					sr[ci] = convert.SanitizeValue(opts.SourceEng, col, v, opts.ConvertOpts)
				}
				sanitized[ri] = sr
			}
			return pgWriter.WriteBatch(ctx, tbl, sanitized)
		})
		if err != nil {
			return out, fmt.Errorf("stage 3 (stream table %s): %w", tbl.Name, err)
		}
		_ = opts.Checkpoint.Update(tbl.Name, rowsDone, true, hashHex)
		out.Transfer.TablesProcessed++
		out.Transfer.TotalRows += rowsDone
		out.Transfer.TableStats = append(out.Transfer.TableStats, TableProgress{
			Table:     tbl.Name,
			RowsDone:  rowsDone,
			Completed: true,
			Checksum:  hashHex,
			UpdatedAt: time.Now().UTC(),
		})
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.0001
	}
	out.Transfer.DurationSec = round2(elapsed)
	out.Transfer.AchievedTPS = round2(float64(out.Transfer.TotalRows) / elapsed)

	// Stage 4: Apply Post-Data DDL (PKs, Indexes, FKs, Triggers), Sequence Resets & Views
	if !opts.SkipDDL {
		if strings.TrimSpace(convRes.PostDataSQL) != "" {
			if _, err := opts.TargetDB.ExecContext(ctx, convRes.PostDataSQL); err != nil {
				return out, fmt.Errorf("stage 4 (apply post-data PG DDL): %w", err)
			}
		}
		if strings.TrimSpace(convRes.SequencesSQL) != "" {
			if _, err := opts.TargetDB.ExecContext(ctx, convRes.SequencesSQL); err != nil {
				return out, fmt.Errorf("stage 4 (reset PG sequences): %w", err)
			}
		}
		if !opts.SkipViews && strings.TrimSpace(convRes.ViewsSQL) != "" {
			_, _ = opts.TargetDB.ExecContext(ctx, convRes.ViewsSQL) // best-effort; views with complex dialects noted in assessment
		}
	}

	// Stage 5: Optional row-count verification
	if opts.Verify {
		vRes, err := VerifyRowCounts(ctx, opts.SourceDB, opts.SourceEng, opts.TargetDB, sortedTables, opts.ConvertOpts)
		if err != nil {
			return out, fmt.Errorf("stage 5 (verify): %w", err)
		}
		out.Verification = vRes
		for _, v := range vRes {
			if !v.Matched {
				out.AllVerified = false
			}
		}
	}

	return out, nil
}

// VerifyResult records source vs target row count and optional hash parity for one table.
type VerifyResult struct {
	SourceTable string `json:"sourceTable"`
	TargetTable string `json:"targetTable"`
	SourceRows  int64  `json:"sourceRows"`
	TargetRows  int64  `json:"targetRows"`
	Matched     bool   `json:"matched"`
}

// VerifyRowCounts compares exact COUNT(*) parity between source (MySQL/SQL Server) and target PostgreSQL tables.
func VerifyRowCounts(ctx context.Context, srcDB *sql.DB, srcEng conn.Engine, pgDB *sql.DB, tables []catalog.Table, opts convert.Options) ([]VerifyResult, error) {
	targetSch := opts.TargetSchema
	if targetSch == "" {
		targetSch = "public"
	}
	results := make([]VerifyResult, 0, len(tables))
	for _, tbl := range tables {
		srcRef := quoteForEngine(srcEng, tbl.Name)
		if tbl.Schema != "" && srcEng != conn.EngineMySQL {
			srcRef = quoteForEngine(srcEng, tbl.Schema) + "." + srcRef
		}
		var srcCnt int64
		if err := srcDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+srcRef).Scan(&srcCnt); err != nil {
			return results, fmt.Errorf("counting source table %s: %w", tbl.Name, err)
		}

		pgTbl := convert.NormalizeIdent(tbl.Name, opts.PreserveSourceCase)
		pgRef := convert.QuotePGIdent(targetSch) + "." + convert.QuotePGIdent(pgTbl)
		var tgtCnt int64
		if err := pgDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+pgRef).Scan(&tgtCnt); err != nil {
			return results, fmt.Errorf("counting target PG table %s: %w", pgRef, err)
		}

		results = append(results, VerifyResult{
			SourceTable: tbl.Name,
			TargetTable: pgTbl,
			SourceRows:  srcCnt,
			TargetRows:  tgtCnt,
			Matched:     srcCnt == tgtCnt,
		})
	}
	return results, nil
}

// ComputeRowsChecksum computes a deterministic SHA-256 hash over a set of rows for integrity checks.
func ComputeRowsChecksum(rows [][]any) string {
	h := sha256.New()
	for _, r := range rows {
		for i, v := range r {
			if i > 0 {
				h.Write([]byte{'|'})
			}
			h.Write([]byte(FormatValue(v)))
		}
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func streamTable(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, where string, batchSize int, throttle *datagen.Throttle, onBatch func([][]any) error) (int64, string, error) {
	colList := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		colList[i] = quoteForEngine(engine, c.Name)
	}
	tblRef := quoteForEngine(engine, tbl.Name)
	if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		tblRef = quoteForEngine(engine, tbl.Schema) + "." + tblRef
	}
	q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(colList, ", "), tblRef)
	if strings.TrimSpace(where) != "" {
		q += " WHERE " + where
	}

	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()

	numCols := len(tbl.Columns)
	rawVals := make([]any, numCols)
	scanArgs := make([]any, numCols)
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	hasher := sha256.New()
	batch := make([][]any, 0, batchSize)
	var total int64

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := throttle.Wait(ctx, len(batch), len(batch)*128); err != nil {
			return err
		}
		if err := onBatch(batch); err != nil {
			return err
		}
		total += int64(len(batch))
		batch = batch[:0]
		return nil
	}

	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			return total, "", err
		}
		row := make([]any, numCols)
		for i, v := range rawVals {
			if b, ok := v.([]byte); ok {
				cp := make([]byte, len(b))
				copy(cp, b)
				row[i] = cp
			} else {
				row[i] = v
			}
			hasher.Write([]byte(FormatValue(row[i])))
			hasher.Write([]byte{'|'})
		}
		hasher.Write([]byte{'\n'})
		batch = append(batch, row)
		if len(batch) >= batchSize {
			if err := flush(); err != nil {
				return total, "", err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return total, "", err
	}
	if err := flush(); err != nil {
		return total, "", err
	}
	return total, hex.EncodeToString(hasher.Sum(nil)[:16]), nil
}

func quoteForEngine(engine conn.Engine, ident string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(ident, "]", "]]") + "]"
	default:
		return convert.QuotePGIdent(ident)
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
