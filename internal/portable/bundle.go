package portable

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
)

const BundleFormatVersion = "csdp/v1"

// ShardMeta records one immutable compressed shard inside an engine-independent portable bundle.
type ShardMeta struct {
	Table      string `json:"table"`
	ShardIndex int    `json:"shardIndex"`
	Path       string `json:"path"`
	Rows       int64  `json:"rows"`
	SHA256     string `json:"sha256"`
	MinPK      *int64 `json:"minPk,omitempty"`
	MaxPK      *int64 `json:"maxPk,omitempty"`
}

// Manifest is the root metadata file (`manifest.json`) describing an engine-independent database bundle
// stored locally or in Google Cloud Storage (`gs://bucket/prefix`).
type Manifest struct {
	FormatVersion string                 `json:"formatVersion"`
	CreatedAt     time.Time              `json:"createdAt"`
	SourceEngine  conn.Engine            `json:"sourceEngine"`
	Database      string                 `json:"database,omitempty"`
	ShardRows     int64                  `json:"shardRows"`
	TotalTables   int                    `json:"totalTables"`
	TotalRows     int64                  `json:"totalRows"`
	LoadOrder     []string               `json:"loadOrder"`
	Schema        catalog.DatabaseSchema `json:"schema"`
	Shards        []ShardMeta            `json:"shards"`
}

// KeysetRange represents a lock-free numeric primary-key shard `[Start, End]` for 1TB+ parallel reads.
type KeysetRange struct {
	Index int
	Start int64
	End   int64
}

// BuildKeysetRanges partitions `[minID, maxID]` into lock-free contiguous range shards of `shardRows`
// eliminating slow SQL `OFFSET` scans on billion-row / 1TB tables.
func BuildKeysetRanges(minID, maxID, shardRows int64) []KeysetRange {
	if shardRows <= 0 {
		shardRows = 250_000
	}
	if maxID < minID {
		return nil
	}
	var out []KeysetRange
	idx := 0
	for cur := minID; cur <= maxID; cur += shardRows {
		end := cur + shardRows - 1
		if end > maxID {
			end = maxID
		}
		out = append(out, KeysetRange{Index: idx, Start: cur, End: end})
		idx++
	}
	return out
}

// PackOptions configures exporting ANY database engine into an engine-independent portable bundle
// (on local disk OR Google Cloud Storage `gs://bucket/prefix`).
type PackOptions struct {
	DB          *sql.DB
	Engine      conn.Engine
	Database    string
	Store       storage.Store
	ShardRows   int64   // rows per compressed shard (default 100,000; tune to ~250MB shards for 1TB loads)
	Concurrency int     // parallel keyset shard workers (default 4)
	MaxTPS      float64 // optional read throttle
	MaxRate     int64   // optional byte rate throttle
}

// Pack exports an entire database into an engine-independent `csdp/v1` portable bundle
// using parallel keyset-range sharding when tables have a single integer PK (enabling 1TB+ streaming to GCS).
func Pack(ctx context.Context, opts PackOptions) (Manifest, error) {
	if opts.ShardRows <= 0 {
		opts.ShardRows = 100_000
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}

	ds, err := catalog.Introspect(ctx, opts.DB, opts.Engine, opts.Database)
	if err != nil {
		return Manifest{}, fmt.Errorf("introspecting source database: %w", err)
	}
	sorted, _ := catalog.TopoSort(ds.Tables)
	ds.Tables = sorted

	manifest := Manifest{
		FormatVersion: BundleFormatVersion,
		CreatedAt:     time.Now().UTC(),
		SourceEngine:  opts.Engine,
		Database:      opts.Database,
		ShardRows:     opts.ShardRows,
		TotalTables:   len(sorted),
		Schema:        ds,
	}
	for _, t := range sorted {
		manifest.LoadOrder = append(manifest.LoadOrder, t.Name)
	}

	throttle := datagen.NewThrottle(opts.MaxTPS, opts.MaxRate)

	for _, tbl := range sorted {
		shards, rowsDone, err := packTable(ctx, opts.DB, opts.Engine, tbl, opts.Store, opts.ShardRows, opts.Concurrency, throttle)
		if err != nil {
			return manifest, fmt.Errorf("packing table %s: %w", tbl.Name, err)
		}
		manifest.Shards = append(manifest.Shards, shards...)
		manifest.TotalRows += rowsDone
	}

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return manifest, err
	}
	if err := opts.Store.WriteBytes(ctx, "manifest.json", append(raw, '\n')); err != nil {
		return manifest, fmt.Errorf("writing manifest.json: %w", err)
	}
	return manifest, nil
}

func packTable(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, store storage.Store, shardRows int64, concurrency int, throttle *datagen.Throttle) ([]ShardMeta, int64, error) {
	// Detect if table qualifies for lock-free parallel integer PK keyset sharding (crucial for 1TB+!)
	pkCol, canShard := singleIntPK(tbl)
	if canShard && engine != conn.EngineSQLite {
		minID, maxID, ok := queryPKBounds(ctx, db, engine, tbl, pkCol)
		if ok && maxID-minID+1 > shardRows {
			ranges := BuildKeysetRanges(minID, maxID, shardRows)
			return packTableParallelRanges(ctx, db, engine, tbl, pkCol, ranges, store, concurrency, throttle)
		}
	}

	// Sequential streaming split into fixed-row compressed shards
	return packTableStreamShards(ctx, db, engine, tbl, store, shardRows, throttle)
}

func packTableParallelRanges(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, pkCol string, ranges []KeysetRange, store storage.Store, concurrency int, throttle *datagen.Throttle) ([]ShardMeta, int64, error) {
	if concurrency > len(ranges) {
		concurrency = len(ranges)
	}
	jobs := make(chan KeysetRange, len(ranges))
	for _, r := range ranges {
		jobs <- r
	}
	close(jobs)

	results := make([]ShardMeta, len(ranges))
	var (
		mu       sync.Mutex
		firstErr error
		total    int64
		wg       sync.WaitGroup
	)

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for kr := range jobs {
				where := fmt.Sprintf("%s >= %d AND %s <= %d", quoteIdent(engine, pkCol), kr.Start, quoteIdent(engine, pkCol), kr.End)
				relPath := fmt.Sprintf("shards/%s/part-%05d.jsonl.gz", tbl.Name, kr.Index)
				meta, err := writeQueryShard(ctx, db, engine, tbl, where, relPath, kr.Index, store, throttle)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = err
				} else if err == nil {
					s, e := kr.Start, kr.End
					meta.MinPK = &s
					meta.MaxPK = &e
					results[kr.Index] = meta
					total += meta.Rows
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, total, firstErr
	}
	var nonEmpty []ShardMeta
	for _, m := range results {
		if m.Rows > 0 {
			nonEmpty = append(nonEmpty, m)
		}
	}
	return nonEmpty, total, nil
}

func packTableStreamShards(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, store storage.Store, shardRows int64, throttle *datagen.Throttle) ([]ShardMeta, int64, error) {
	q := buildSelectSQL(engine, tbl, "")
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	numCols := len(tbl.Columns)
	rawVals := make([]any, numCols)
	scanArgs := make([]any, numCols)
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	var (
		shards    []ShardMeta
		shardIdx  int
		curRows   int64
		totalRows int64
		wc        io.WriteCloser
		gz        *gzip.Writer
		bw        *bufio.Writer
		hasher    = sha256.New()
		curPath   string
	)

	openShard := func() error {
		curPath = fmt.Sprintf("shards/%s/part-%05d.jsonl.gz", tbl.Name, shardIdx)
		var oErr error
		wc, oErr = store.OpenWriter(ctx, curPath)
		if oErr != nil {
			return oErr
		}
		gz = gzip.NewWriter(wc)
		bw = bufio.NewWriterSize(gz, 128*1024)
		hasher.Reset()
		curRows = 0
		return nil
	}

	closeShard := func() error {
		if wc == nil {
			return nil
		}
		_ = bw.Flush()
		_ = gz.Close()
		err := wc.Close()
		wc = nil
		if err != nil {
			return err
		}
		shards = append(shards, ShardMeta{
			Table:      tbl.Name,
			ShardIndex: shardIdx,
			Path:       curPath,
			Rows:       curRows,
			SHA256:     hex.EncodeToString(hasher.Sum(nil)[:16]),
		})
		shardIdx++
		return nil
	}

	obj := make(map[string]any, numCols)
	for rows.Next() {
		if wc == nil {
			if err := openShard(); err != nil {
				return nil, totalRows, err
			}
		}
		if err := rows.Scan(scanArgs...); err != nil {
			_ = closeShard()
			return nil, totalRows, err
		}
		for i, col := range tbl.Columns {
			v := rawVals[i]
			if b, ok := v.([]byte); ok {
				if isBinaryCol(col) {
					obj[col.Name] = "\\x" + hex.EncodeToString(b)
				} else {
					obj[col.Name] = string(b)
				}
			} else if ts, ok := v.(time.Time); ok {
				obj[col.Name] = ts.UTC().Format(time.RFC3339Nano)
			} else {
				obj[col.Name] = v
			}
		}
		line, err := json.Marshal(obj)
		if err != nil {
			_ = closeShard()
			return nil, totalRows, err
		}
		line = append(line, '\n')
		if err := throttle.Wait(ctx, 1, len(line)); err != nil {
			_ = closeShard()
			return nil, totalRows, err
		}
		if _, err := bw.Write(line); err != nil {
			_ = closeShard()
			return nil, totalRows, err
		}
		hasher.Write(line)
		curRows++
		totalRows++
		if curRows >= shardRows {
			if err := closeShard(); err != nil {
				return nil, totalRows, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = closeShard()
		return nil, totalRows, err
	}
	if err := closeShard(); err != nil {
		return nil, totalRows, err
	}
	return shards, totalRows, nil
}

func writeQueryShard(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, where, relPath string, shardIdx int, store storage.Store, throttle *datagen.Throttle) (ShardMeta, error) {
	q := buildSelectSQL(engine, tbl, where)
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return ShardMeta{}, err
	}
	defer rows.Close()

	wc, err := store.OpenWriter(ctx, relPath)
	if err != nil {
		return ShardMeta{}, err
	}
	gz := gzip.NewWriter(wc)
	bw := bufio.NewWriterSize(gz, 128*1024)
	hasher := sha256.New()

	numCols := len(tbl.Columns)
	rawVals := make([]any, numCols)
	scanArgs := make([]any, numCols)
	for i := range rawVals {
		scanArgs[i] = &rawVals[i]
	}

	var count int64
	obj := make(map[string]any, numCols)
	for rows.Next() {
		if err := rows.Scan(scanArgs...); err != nil {
			_ = gz.Close()
			_ = wc.Close()
			return ShardMeta{}, err
		}
		for i, col := range tbl.Columns {
			v := rawVals[i]
			if b, ok := v.([]byte); ok {
				if isBinaryCol(col) {
					obj[col.Name] = "\\x" + hex.EncodeToString(b)
				} else {
					obj[col.Name] = string(b)
				}
			} else if ts, ok := v.(time.Time); ok {
				obj[col.Name] = ts.UTC().Format(time.RFC3339Nano)
			} else {
				obj[col.Name] = v
			}
		}
		line, err := json.Marshal(obj)
		if err != nil {
			_ = gz.Close()
			_ = wc.Close()
			return ShardMeta{}, err
		}
		line = append(line, '\n')
		if err := throttle.Wait(ctx, 1, len(line)); err != nil {
			_ = gz.Close()
			_ = wc.Close()
			return ShardMeta{}, err
		}
		if _, err := bw.Write(line); err != nil {
			_ = gz.Close()
			_ = wc.Close()
			return ShardMeta{}, err
		}
		hasher.Write(line)
		count++
	}
	_ = bw.Flush()
	_ = gz.Close()
	if err := wc.Close(); err != nil {
		return ShardMeta{}, err
	}
	return ShardMeta{
		Table:      tbl.Name,
		ShardIndex: shardIdx,
		Path:       relPath,
		Rows:       count,
		SHA256:     hex.EncodeToString(hasher.Sum(nil)[:16]),
	}, rows.Err()
}

// UnpackOptions configures loading an engine-independent portable bundle into ANY target engine
// (PostgreSQL, MySQL, SQL Server, or SQLite) with automatic DDL creation, value sanitization & SHA-256 verification.
type UnpackOptions struct {
	Store       storage.Store
	TargetDB    *sql.DB
	TargetEng   conn.Engine
	ConvertOpts convert.Options
	BatchSize   int
	MaxTPS      float64
	MaxRate     int64
	SkipDDL     bool
	Checkpoint  *transfer.Checkpoint
}

// UnpackReport captures the full portable import outcome including per-shard integrity verification.
type UnpackReport struct {
	SourceEngine   conn.Engine `json:"sourceEngine"`
	TargetEngine   conn.Engine `json:"targetEngine"`
	ShardsLoaded   int         `json:"shardsLoaded"`
	ShardsSkipped  int         `json:"shardsSkipped"`
	RowsLoaded     int64       `json:"rowsLoaded"`
	ChecksumsValid bool        `json:"checksumsValid"`
	DurationSec    float64     `json:"durationSeconds"`
}

// Unpack loads a `csdp/v1` engine-independent bundle (from disk or GCS) into any target database,
// automatically generating target DDL, verifying shard SHA-256 checksums, and sanitizing values.
func Unpack(ctx context.Context, opts UnpackOptions) (UnpackReport, error) {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 2000
	}
	rawManifest, err := opts.Store.ReadBytes(ctx, "manifest.json")
	if err != nil {
		return UnpackReport{}, fmt.Errorf("reading portable manifest.json: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return UnpackReport{}, fmt.Errorf("parsing manifest.json: %w", err)
	}

	start := time.Now()
	rep := UnpackReport{
		SourceEngine:   m.SourceEngine,
		TargetEngine:   opts.TargetEng,
		ChecksumsValid: true,
	}

	// Stage 1: Create target tables automatically (2-phase PG DDL when targeting Postgres, bootstrap DDL otherwise)
	var pgConv convert.Result
	if !opts.SkipDDL {
		if opts.TargetEng == conn.EnginePostgres {
			pgConv = convert.ToPostgres(m.Schema, opts.ConvertOpts)
			if _, err := opts.TargetDB.ExecContext(ctx, pgConv.PreDataSQL); err != nil {
				return rep, fmt.Errorf("applying PostgreSQL pre-data DDL: %w", err)
			}
		} else {
			ddl := datagen.RenderBootstrapDDL(m.Schema, opts.TargetEng)
			if _, err := opts.TargetDB.ExecContext(ctx, ddl); err != nil {
				return rep, fmt.Errorf("applying %s bootstrap DDL: %w", opts.TargetEng, err)
			}
		}
	}

	tblMap := make(map[string]catalog.Table, len(m.Schema.Tables))
	for _, t := range m.Schema.Tables {
		tblMap[strings.ToLower(t.Name)] = t
	}

	writer := &transfer.SQLBatchWriter{
		DB:               opts.TargetDB,
		Engine:           opts.TargetEng,
		NormalizePGNames: opts.TargetEng == conn.EnginePostgres,
		PreserveCase:     opts.ConvertOpts.PreserveSourceCase,
	}
	throttle := datagen.NewThrottle(opts.MaxTPS, opts.MaxRate)

	// Stage 2: Load each shard in manifest FK order, verifying SHA-256 integrity on the fly
	for _, sh := range m.Shards {
		ckptKey := fmt.Sprintf("%s#%05d", sh.Table, sh.ShardIndex)
		if opts.Checkpoint.IsCompleted(ckptKey) {
			rep.ShardsSkipped++
			continue
		}
		tbl, ok := tblMap[strings.ToLower(sh.Table)]
		if !ok {
			continue
		}
		rc, err := opts.Store.OpenReader(ctx, sh.Path)
		if err != nil {
			return rep, fmt.Errorf("opening shard %s: %w", sh.Path, err)
		}
		gz, err := gzip.NewReader(rc)
		if err != nil {
			_ = rc.Close()
			return rep, fmt.Errorf("opening gzip stream for %s: %w", sh.Path, err)
		}

		hasher := sha256.New()
		sc := bufio.NewScanner(gz)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)

		batch := make([][]any, 0, opts.BatchSize)
		var shardRows int64
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			if err := throttle.Wait(ctx, len(batch), len(batch)*128); err != nil {
				return err
			}
			if err := writer.WriteBatch(ctx, tbl, batch); err != nil {
				return err
			}
			shardRows += int64(len(batch))
			batch = batch[:0]
			return nil
		}

		for sc.Scan() {
			rawLine := append([]byte(sc.Text()), '\n')
			hasher.Write(rawLine)
			var obj map[string]any
			if err := json.Unmarshal(rawLine, &obj); err != nil {
				_ = gz.Close()
				_ = rc.Close()
				return rep, fmt.Errorf("corrupt JSONL row in %s: %w", sh.Path, err)
			}
			row := make([]any, len(tbl.Columns))
			for i, col := range tbl.Columns {
				v := obj[col.Name]
				if opts.TargetEng == conn.EnginePostgres {
					v = convert.SanitizeValue(m.SourceEngine, col, v, opts.ConvertOpts)
				}
				row[i] = v
			}
			batch = append(batch, row)
			if len(batch) >= opts.BatchSize {
				if err := flush(); err != nil {
					_ = gz.Close()
					_ = rc.Close()
					return rep, err
				}
			}
		}
		if err := sc.Err(); err != nil {
			_ = gz.Close()
			_ = rc.Close()
			return rep, err
		}
		if err := flush(); err != nil {
			_ = gz.Close()
			_ = rc.Close()
			return rep, err
		}
		_ = gz.Close()
		_ = rc.Close()

		gotHash := hex.EncodeToString(hasher.Sum(nil)[:16])
		if sh.SHA256 != "" && gotHash != sh.SHA256 {
			rep.ChecksumsValid = false
			return rep, fmt.Errorf("shard integrity mismatch on %s: got sha256=%s want=%s", sh.Path, gotHash, sh.SHA256)
		}
		_ = opts.Checkpoint.Update(ckptKey, shardRows, true, gotHash)
		rep.ShardsLoaded++
		rep.RowsLoaded += shardRows
	}

	// Stage 3: Apply PostgreSQL Post-Data DDL (PKs, Indexes, FKs, Triggers, Sequences)
	if !opts.SkipDDL && opts.TargetEng == conn.EnginePostgres {
		if strings.TrimSpace(pgConv.PostDataSQL) != "" {
			if _, err := opts.TargetDB.ExecContext(ctx, pgConv.PostDataSQL); err != nil {
				return rep, fmt.Errorf("applying PostgreSQL post-data DDL: %w", err)
			}
		}
		if strings.TrimSpace(pgConv.SequencesSQL) != "" {
			if _, err := opts.TargetDB.ExecContext(ctx, pgConv.SequencesSQL); err != nil {
				return rep, fmt.Errorf("resetting PostgreSQL sequences: %w", err)
			}
		}
	}

	rep.DurationSec = float64(int64(time.Since(start).Seconds()*100+0.5)) / 100
	return rep, nil
}

func singleIntPK(tbl catalog.Table) (string, bool) {
	if len(tbl.PrimaryKey) != 1 {
		return "", false
	}
	pk := tbl.PrimaryKey[0]
	for _, c := range tbl.Columns {
		if strings.EqualFold(c.Name, pk) {
			dt := strings.ToLower(c.DataType)
			if strings.Contains(dt, "int") {
				return c.Name, true
			}
		}
	}
	return "", false
}

func queryPKBounds(ctx context.Context, db *sql.DB, engine conn.Engine, tbl catalog.Table, pkCol string) (int64, int64, bool) {
	q := fmt.Sprintf("SELECT MIN(%s), MAX(%s) FROM %s", quoteIdent(engine, pkCol), quoteIdent(engine, pkCol), qualTable(engine, tbl))
	var minV, maxV sql.NullInt64
	if err := db.QueryRowContext(ctx, q).Scan(&minV, &maxV); err != nil || !minV.Valid || !maxV.Valid {
		return 0, 0, false
	}
	return minV.Int64, maxV.Int64, true
}

func buildSelectSQL(engine conn.Engine, tbl catalog.Table, where string) string {
	cols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		cols[i] = quoteIdent(engine, c.Name)
	}
	q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(cols, ", "), qualTable(engine, tbl))
	if where != "" {
		q += " WHERE " + where
	}
	return q
}

func qualTable(engine conn.Engine, tbl catalog.Table) string {
	t := quoteIdent(engine, tbl.Name)
	if tbl.Schema != "" && engine != conn.EngineMySQL && engine != conn.EngineSQLite {
		return quoteIdent(engine, tbl.Schema) + "." + t
	}
	return t
}

func quoteIdent(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}

func isBinaryCol(c catalog.Column) bool {
	dt := strings.ToLower(c.DataType)
	return strings.Contains(dt, "blob") || strings.Contains(dt, "binary") || dt == "bytea" || dt == "image" || dt == "rowversion"
}
