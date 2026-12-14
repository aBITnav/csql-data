package transfer

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/convert"
)

// Format identifies supported export/import file formats.
type Format string

const (
	FormatCSV     Format = "csv"
	FormatJSONL   Format = "jsonl"
	FormatSQL     Format = "sql"
	FormatParquet Format = "parquet"
)

// ParseFormat validates an export/import format string.
func ParseFormat(raw string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(raw))) {
	case FormatCSV:
		return FormatCSV, nil
	case FormatJSONL, "json", "ndjson":
		return FormatJSONL, nil
	case FormatSQL:
		return FormatSQL, nil
	case FormatParquet, "pq":
		return FormatParquet, nil
	default:
		return "", fmt.Errorf("unsupported format %q (supported: csv, jsonl, sql, parquet)", raw)
	}
}

// FileBatchWriter implements datagen.BatchWriter by streaming batches into CSV, JSONL, or SQL files
// (with optional transparent gzip compression), one file per table inside OutDir.
type FileBatchWriter struct {
	OutDir   string
	Format   Format
	Compress bool

	mu    sync.Mutex
	sinks map[string]*tableSink
}

type tableSink struct {
	file    *os.File
	gz      *gzip.Writer
	buf     *bufio.Writer
	csvW    *csv.Writer
	cols    []string
	table   string
	headers bool
}

// NewFileBatchWriter initializes a thread-safe file-backed BatchWriter.
func NewFileBatchWriter(outDir string, format Format, compress bool) (*FileBatchWriter, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	return &FileBatchWriter{
		OutDir:   outDir,
		Format:   format,
		Compress: compress,
		sinks:    make(map[string]*tableSink),
	}, nil
}

// WriteBatch writes a batch of synthetic or exported rows to the table's output file.
func (w *FileBatchWriter) WriteBatch(_ context.Context, tbl catalog.Table, rows [][]any) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	sink, err := w.getOrCreateSink(tbl)
	if err != nil {
		return err
	}

	switch w.Format {
	case FormatCSV:
		if !sink.headers {
			if err := sink.csvW.Write(sink.cols); err != nil {
				return err
			}
			sink.headers = true
		}
		rec := make([]string, len(sink.cols))
		for _, r := range rows {
			for i := range sink.cols {
				if i < len(r) {
					rec[i] = FormatValue(r[i])
				} else {
					rec[i] = ""
				}
			}
			if err := sink.csvW.Write(rec); err != nil {
				return err
			}
		}
		sink.csvW.Flush()
		return sink.csvW.Error()

	case FormatJSONL:
		obj := make(map[string]any, len(sink.cols))
		for _, r := range rows {
			for i, col := range sink.cols {
				if i < len(r) {
					obj[col] = normalizeJSONValue(r[i])
				} else {
					obj[col] = nil
				}
			}
			b, err := json.Marshal(obj)
			if err != nil {
				return err
			}
			if _, err := sink.buf.Write(b); err != nil {
				return err
			}
			if err := sink.buf.WriteByte('\n'); err != nil {
				return err
			}
		}
		return sink.buf.Flush()

	case FormatSQL:
		if len(rows) == 0 {
			return nil
		}
		qCols := make([]string, len(sink.cols))
		for i, c := range sink.cols {
			qCols[i] = convert.QuotePGIdent(c)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "INSERT INTO %s (%s) VALUES\n", convert.QuotePGIdent(sink.table), strings.Join(qCols, ", "))
		for ri, r := range rows {
			b.WriteString("  (")
			for ci := range sink.cols {
				if ci > 0 {
					b.WriteString(", ")
				}
				var v any
				if ci < len(r) {
					v = r[ci]
				}
				b.WriteString(SQLLiteral(v))
			}
			if ri < len(rows)-1 {
				b.WriteString("),\n")
			} else {
				b.WriteString(");\n")
			}
		}
		if _, err := sink.buf.WriteString(b.String()); err != nil {
			return err
		}
		return sink.buf.Flush()
	}

	return fmt.Errorf("unsupported format %q", w.Format)
}

// Close flushes and closes all open table files.
func (w *FileBatchWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var firstErr error
	for _, s := range w.sinks {
		if s.csvW != nil {
			s.csvW.Flush()
		}
		if s.buf != nil {
			_ = s.buf.Flush()
		}
		if s.gz != nil {
			if err := s.gz.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.file != nil {
			if err := s.file.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	w.sinks = make(map[string]*tableSink)
	return firstErr
}

func (w *FileBatchWriter) getOrCreateSink(tbl catalog.Table) (*tableSink, error) {
	key := strings.ToLower(tbl.Name)
	if s, ok := w.sinks[key]; ok {
		return s, nil
	}
	ext := string(w.Format)
	if w.Compress {
		ext += ".gz"
	}
	path := filepath.Join(w.OutDir, fmt.Sprintf("%s.%s", tbl.Name, ext))
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	var out io.Writer = f
	var gz *gzip.Writer
	if w.Compress {
		gz = gzip.NewWriter(f)
		out = gz
	}
	bw := bufio.NewWriterSize(out, 128*1024)
	cols := make([]string, len(tbl.Columns))
	for i, c := range tbl.Columns {
		cols[i] = c.Name
	}

	sink := &tableSink{
		file:  f,
		gz:    gz,
		buf:   bw,
		cols:  cols,
		table: tbl.Name,
	}
	if w.Format == FormatCSV {
		sink.csvW = csv.NewWriter(bw)
	}
	w.sinks[key] = sink
	return sink, nil
}

// StoreBatchWriter streams CSV/JSONL/SQL batches directly into ANY storage.Store (local OR Google Cloud Storage `gs://`).
type StoreBatchWriter struct {
	ctx      context.Context
	store    interface {
		OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error)
	}
	Format   Format
	Compress bool

	mu    sync.Mutex
	sinks map[string]*storeSink
}

type storeSink struct {
	wc      io.WriteCloser
	gz      *gzip.Writer
	buf     *bufio.Writer
	csvW    *csv.Writer
	cols    []string
	table   string
	headers bool
}

// NewStoreBatchWriter creates a BatchWriter backed by a local or GCS storage.Store.
func NewStoreBatchWriter(ctx context.Context, store interface {
	OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error)
}, format Format, compress bool) (*StoreBatchWriter, error) {
	return &StoreBatchWriter{
		ctx:      ctx,
		store:    store,
		Format:   format,
		Compress: compress,
		sinks:    make(map[string]*storeSink),
	}, nil
}

func (w *StoreBatchWriter) WriteBatch(_ context.Context, tbl catalog.Table, rows [][]any) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	key := strings.ToLower(tbl.Name)
	sink, ok := w.sinks[key]
	if !ok {
		ext := string(w.Format)
		if w.Compress {
			ext += ".gz"
		}
		wc, err := w.store.OpenWriter(w.ctx, fmt.Sprintf("%s.%s", tbl.Name, ext))
		if err != nil {
			return err
		}
		var out io.Writer = wc
		var gz *gzip.Writer
		if w.Compress {
			gz = gzip.NewWriter(wc)
			out = gz
		}
		bw := bufio.NewWriterSize(out, 128*1024)
		cols := make([]string, len(tbl.Columns))
		for i, c := range tbl.Columns {
			cols[i] = c.Name
		}
		sink = &storeSink{wc: wc, gz: gz, buf: bw, cols: cols, table: tbl.Name}
		if w.Format == FormatCSV {
			sink.csvW = csv.NewWriter(bw)
		}
		w.sinks[key] = sink
	}

	switch w.Format {
	case FormatCSV:
		if !sink.headers {
			if err := sink.csvW.Write(sink.cols); err != nil {
				return err
			}
			sink.headers = true
		}
		rec := make([]string, len(sink.cols))
		for _, r := range rows {
			for i := range sink.cols {
				if i < len(r) {
					rec[i] = FormatValue(r[i])
				} else {
					rec[i] = ""
				}
			}
			if err := sink.csvW.Write(rec); err != nil {
				return err
			}
		}
		sink.csvW.Flush()
		return sink.csvW.Error()

	case FormatJSONL:
		obj := make(map[string]any, len(sink.cols))
		for _, r := range rows {
			for i, col := range sink.cols {
				if i < len(r) {
					obj[col] = normalizeJSONValue(r[i])
				} else {
					obj[col] = nil
				}
			}
			b, err := json.Marshal(obj)
			if err != nil {
				return err
			}
			if _, err := sink.buf.Write(append(b, '\n')); err != nil {
				return err
			}
		}
		return sink.buf.Flush()

	default:
		if len(rows) == 0 {
			return nil
		}
		qCols := make([]string, len(sink.cols))
		for i, c := range sink.cols {
			qCols[i] = convert.QuotePGIdent(c)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "INSERT INTO %s (%s) VALUES\n", convert.QuotePGIdent(sink.table), strings.Join(qCols, ", "))
		for ri, r := range rows {
			b.WriteString("  (")
			for ci := range sink.cols {
				if ci > 0 {
					b.WriteString(", ")
				}
				var v any
				if ci < len(r) {
					v = r[ci]
				}
				b.WriteString(SQLLiteral(v))
			}
			if ri < len(rows)-1 {
				b.WriteString("),\n")
			} else {
				b.WriteString(");\n")
			}
		}
		if _, err := sink.buf.WriteString(b.String()); err != nil {
			return err
		}
		return sink.buf.Flush()
	}
}

func (w *StoreBatchWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var firstErr error
	for _, s := range w.sinks {
		if s.csvW != nil {
			s.csvW.Flush()
		}
		if s.buf != nil {
			_ = s.buf.Flush()
		}
		if s.gz != nil {
			if err := s.gz.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.wc != nil {
			if err := s.wc.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	w.sinks = make(map[string]*storeSink)
	return firstErr
}

// ReadRowsFromFile streams rows from a CSV or JSONL file (auto-detecting `.gz`) in chunks of batchSize.
func ReadRowsFromFile(path string, format Format, batchSize int, onBatch func(cols []string, rows [][]any) error) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return ReadRowsFromReader(f, strings.HasSuffix(strings.ToLower(path), ".gz"), format, batchSize, onBatch)
}

// ReadRowsFromReader streams rows from any io.Reader (local file or GCS object stream).
func ReadRowsFromReader(src io.Reader, isGzip bool, format Format, batchSize int, onBatch func(cols []string, rows [][]any) error) (int64, error) {
	if batchSize <= 0 {
		batchSize = 1000
	}
	r := src
	if isGzip {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		r = gz
	}

	var total int64
	switch format {
	case FormatCSV:
		cr := csv.NewReader(bufio.NewReaderSize(r, 128*1024))
		cols, err := cr.Read()
		if err != nil {
			if err == io.EOF {
				return 0, nil
			}
			return 0, err
		}
		batch := make([][]any, 0, batchSize)
		for {
			rec, err := cr.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return total, err
			}
			row := make([]any, len(cols))
			for i := range cols {
				if i < len(rec) && rec[i] != "\\N" {
					row[i] = rec[i]
				}
			}
			batch = append(batch, row)
			if len(batch) >= batchSize {
				if err := onBatch(cols, batch); err != nil {
					return total, err
				}
				total += int64(len(batch))
				batch = batch[:0]
			}
		}
		if len(batch) > 0 {
			if err := onBatch(cols, batch); err != nil {
				return total, err
			}
			total += int64(len(batch))
		}
		return total, nil

	case FormatJSONL:
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		var cols []string
		batch := make([][]any, 0, batchSize)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				return total, fmt.Errorf("invalid JSONL row: %w", err)
			}
			if len(cols) == 0 {
				cols = make([]string, 0, len(obj))
				for k := range obj {
					cols = append(cols, k)
				}
				// Sort keys deterministically
				sortStrings(cols)
			}
			row := make([]any, len(cols))
			for i, c := range cols {
				row[i] = obj[c]
			}
			batch = append(batch, row)
			if len(batch) >= batchSize {
				if err := onBatch(cols, batch); err != nil {
					return total, err
				}
				total += int64(len(batch))
				batch = batch[:0]
			}
		}
		if err := sc.Err(); err != nil {
			return total, err
		}
		if len(batch) > 0 {
			if err := onBatch(cols, batch); err != nil {
				return total, err
			}
			total += int64(len(batch))
		}
		return total, nil

	default:
		return 0, fmt.Errorf("streaming row import supports csv and jsonl (got %q)", format)
	}
}

// FormatValue converts an arbitrary SQL/Go value to a clean CSV string representation.
func FormatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "\\N"
	case []byte:
		return "\\x" + hex.EncodeToString(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprintf("%v", x)
	}
}

// SQLLiteral formats a value as a safe SQL literal for `--format sql` dumps.
func SQLLiteral(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case bool:
		if x {
			return "TRUE"
		}
		return "FALSE"
	case int, int32, int64, uint, uint32, uint64, float32, float64:
		return fmt.Sprintf("%v", x)
	case []byte:
		return "'\\x" + hex.EncodeToString(x) + "'"
	case time.Time:
		return "'" + x.UTC().Format(time.RFC3339Nano) + "'"
	default:
		s := fmt.Sprintf("%v", x)
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
}

func normalizeJSONValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return "\\x" + hex.EncodeToString(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	default:
		return x
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
