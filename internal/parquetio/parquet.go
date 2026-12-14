package parquetio

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
	"github.com/parquet-go/parquet-go"
)

// BuildParquetSchema constructs a dynamic Apache Parquet schema matching any catalog.Table
// so files load cleanly into BigQuery, DuckDB, Spark, and Snowflake.
func BuildParquetSchema(tbl catalog.Table) *parquet.Schema {
	group := parquet.Group{}
	for _, col := range tbl.Columns {
		node := columnToNode(col)
		if col.Nullable {
			node = parquet.Optional(node)
		}
		group[col.Name] = node
	}
	return parquet.NewSchema(tbl.Name, group)
}

func columnToNode(col catalog.Column) parquet.Node {
	dt := strings.ToLower(col.DataType)
	switch {
	case strings.Contains(dt, "bool"), dt == "bit":
		return parquet.Leaf(parquet.BooleanType)
	case strings.Contains(dt, "int"):
		return parquet.Leaf(parquet.Int64Type)
	case strings.Contains(dt, "float"), strings.Contains(dt, "double"), dt == "real":
		return parquet.Leaf(parquet.DoubleType)
	case strings.Contains(dt, "blob"), strings.Contains(dt, "bytea"), strings.Contains(dt, "binary"):
		return parquet.Leaf(parquet.ByteArrayType)
	default:
		return parquet.String()
	}
}

// ParquetBatchWriter implements datagen.BatchWriter to write spec-compliant Apache Parquet files
// directly to local disk or Google Cloud Storage (`gs://bucket/prefix/*.parquet`).
type ParquetBatchWriter struct {
	ctx   context.Context
	store storage.Store

	mu    sync.Mutex
	sinks map[string]*pqSink
}

type pqSink struct {
	wc     io.WriteCloser
	schema *parquet.Schema
	writer *parquet.GenericWriter[map[string]any]
	tbl    catalog.Table
}

// NewParquetBatchWriter initializes a Parquet writer backed by any storage.Store (local or GCS).
func NewParquetBatchWriter(ctx context.Context, store storage.Store) *ParquetBatchWriter {
	return &ParquetBatchWriter{
		ctx:   ctx,
		store: store,
		sinks: make(map[string]*pqSink),
	}
}

// WriteBatch encodes a batch of rows as typed Parquet rows and writes them into `<table>.parquet`.
func (w *ParquetBatchWriter) WriteBatch(_ context.Context, tbl catalog.Table, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	key := strings.ToLower(tbl.Name)
	sink, ok := w.sinks[key]
	if !ok {
		wc, err := w.store.OpenWriter(w.ctx, tbl.Name+".parquet")
		if err != nil {
			return err
		}
		sc := BuildParquetSchema(tbl)
		gw := parquet.NewGenericWriter[map[string]any](wc, sc, parquet.Compression(&parquet.Snappy))
		sink = &pqSink{wc: wc, schema: sc, writer: gw, tbl: tbl}
		w.sinks[key] = sink
	}

	records := make([]map[string]any, len(rows))
	for ri, r := range rows {
		m := make(map[string]any, len(tbl.Columns))
		for ci, col := range tbl.Columns {
			var v any
			if ci < len(r) {
				v = r[ci]
			}
			m[col.Name] = coerceForParquet(col, v)
		}
		records[ri] = m
	}

	if _, err := sink.writer.Write(records); err != nil {
		return fmt.Errorf("writing parquet rows for %s: %w", tbl.Name, err)
	}
	return nil
}

// Close flushes Parquet footers & row-group metadata and closes underlying files/GCS streams.
func (w *ParquetBatchWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var firstErr error
	for _, s := range w.sinks {
		if err := s.writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.wc.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	w.sinks = make(map[string]*pqSink)
	return firstErr
}

// ReadParquetRows reads rows from a Parquet stream (local file or GCS object) in batches.
func ReadParquetRows(r io.Reader, batchSize int, onBatch func(cols []string, rows [][]any) error) (int64, error) {
	if batchSize <= 0 {
		batchSize = 1000
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	pf, err := parquet.OpenFile(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return 0, fmt.Errorf("opening parquet file: %w", err)
	}

	fields := pf.Schema().Fields()
	cols := make([]string, len(fields))
	for i, f := range fields {
		cols[i] = f.Name()
	}

	gr := parquet.NewGenericReader[map[string]any](pf, pf.Schema())
	defer gr.Close()

	buf := make([]map[string]any, batchSize)
	var total int64
	for {
		for i := range buf {
			buf[i] = make(map[string]any, len(cols))
		}
		n, rErr := gr.Read(buf)
		if n > 0 {
			rows := make([][]any, n)
			for i := 0; i < n; i++ {
				row := make([]any, len(cols))
				for ci, c := range cols {
					row[ci] = buf[i][c]
				}
				rows[i] = row
			}
			if err := onBatch(cols, rows); err != nil {
				return total, err
			}
			total += int64(n)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return total, rErr
		}
	}
	return total, nil
}

func coerceForParquet(col catalog.Column, v any) any {
	if v == nil {
		return nil
	}
	dt := strings.ToLower(col.DataType)
	switch {
	case strings.Contains(dt, "bool"), dt == "bit":
		switch x := v.(type) {
		case bool:
			return x
		case int64:
			return x != 0
		case int:
			return x != 0
		default:
			return strings.EqualFold(fmt.Sprintf("%v", v), "true") || fmt.Sprintf("%v", v) == "1"
		}
	case strings.Contains(dt, "int"):
		switch x := v.(type) {
		case int64:
			return x
		case int:
			return int64(x)
		case int32:
			return int64(x)
		case float64:
			return int64(x)
		default:
			return int64(0)
		}
	case strings.Contains(dt, "float"), strings.Contains(dt, "double"), dt == "real":
		switch x := v.(type) {
		case float64:
			return x
		case float32:
			return float64(x)
		case int64:
			return float64(x)
		default:
			return float64(0)
		}
	case strings.Contains(dt, "blob"), strings.Contains(dt, "bytea"), strings.Contains(dt, "binary"):
		if b, ok := v.([]byte); ok {
			return b
		}
		return []byte(fmt.Sprintf("%v", v))
	default:
		return transfer.FormatValue(v)
	}
}

// WriteTableToWriter writes a slice of rows matching `tbl` as a spec-compliant Apache Parquet file to `w`.
func WriteTableToWriter(w io.Writer, tbl catalog.Table, rows [][]any) error {
	schema := BuildParquetSchema(tbl)
	gw := parquet.NewGenericWriter[map[string]any](w, schema)
	records := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		rec := make(map[string]any, len(tbl.Columns))
		for i, col := range tbl.Columns {
			if i < len(r) {
				rec[col.Name] = coerceForParquet(col, r[i])
			}
		}
		records = append(records, rec)
	}
	if len(records) > 0 {
		if _, err := gw.Write(records); err != nil {
			_ = gw.Close()
			return err
		}
	}
	return gw.Close()
}

// ReadAll reads all rows and column names from an Apache Parquet ReaderAt.
func ReadAll(r io.ReaderAt, size int64) ([]string, [][]any, error) {
	pf, err := parquet.OpenFile(r, size)
	if err != nil {
		return nil, nil, err
	}
	fields := pf.Schema().Fields()
	cols := make([]string, len(fields))
	for i, f := range fields {
		cols[i] = f.Name()
	}
	gr := parquet.NewGenericReader[map[string]any](pf, pf.Schema())
	defer gr.Close()

	var allRows [][]any
	buf := make([]map[string]any, 256)
	for {
		for i := range buf {
			buf[i] = make(map[string]any, len(cols))
		}
		n, rErr := gr.Read(buf)
		for i := 0; i < n; i++ {
			row := make([]any, len(cols))
			for ci, c := range cols {
				row[ci] = buf[i][c]
			}
			allRows = append(allRows, row)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return cols, allRows, rErr
		}
	}
	return cols, allRows, nil
}
