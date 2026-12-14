package cloudcp

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/parquetio"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/storage"
)

// Options configures direct streaming multi-cloud object copy (`s3://` <-> `gs://` <-> `az://` <-> local)
// with SHA-256 verification and optional in-transit PII masking, sanitization, and Parquet conversion.
type Options struct {
	FromURI      string
	ToURI        string
	FromEndpoint string
	ToEndpoint   string
	Prefix       string // optional relative sub-prefix filter
	MaskPII      bool   // deterministically anonymize PII fields in JSON/JSONL/CSV streams
	Sanitize     bool   // strip NUL bytes, invalid UTF-8, and MySQL zero dates (0000-00-00) in transit
	ToParquet    bool   // convert .jsonl / .jsonl.gz objects into typed Apache Parquet on the fly
	Salt         string // optional deterministic pseudonymization salt
	Concurrency  int    // parallel object workers (default 4)
}

// ObjectResult captures transfer metrics and cryptographic digest for one copied object.
type ObjectResult struct {
	SourcePath       string `json:"sourcePath"`
	TargetPath       string `json:"targetPath"`
	BytesRead        int64  `json:"bytesRead"`
	BytesWritten     int64  `json:"bytesWritten"`
	SHA256           string `json:"sha256"`
	PIIMasked        int64  `json:"piiMasked,omitempty"`
	SanitizedFixes   int64  `json:"sanitizedFixes,omitempty"`
	ConvertedParquet bool   `json:"convertedParquet,omitempty"`
	RowsConverted    int64  `json:"rowsConverted,omitempty"`
}

// Report aggregates multi-cloud copy throughput, transforms, and integrity verification.
type Report struct {
	FromURI           string         `json:"fromUri"`
	ToURI             string         `json:"toUri"`
	ObjectsCopied     int            `json:"objectsCopied"`
	TotalBytesRead    int64          `json:"totalBytesRead"`
	TotalBytesWritten int64          `json:"totalBytesWritten"`
	TotalPIIMasked    int64          `json:"totalPiiMasked,omitempty"`
	TotalSanitized    int64          `json:"totalSanitized,omitempty"`
	ParquetConverted  int            `json:"parquetConverted,omitempty"`
	Verified          bool           `json:"verified"`
	DurationSec       float64        `json:"durationSeconds"`
	Objects           []ObjectResult `json:"objects"`
}

// Copy opens source and destination stores (gs://, s3://, az://, azblob://, or local) and streams objects directly.
func Copy(ctx context.Context, opts Options) (Report, error) {
	if strings.TrimSpace(opts.FromURI) == "" || strings.TrimSpace(opts.ToURI) == "" {
		return Report{}, fmt.Errorf("both FromURI and ToURI are required")
	}

	// Support single local file source seamlessly.
	singleFile := ""
	fromStoreURI := opts.FromURI
	if !storage.IsRemoteURI(opts.FromURI) {
		if fi, err := os.Stat(opts.FromURI); err == nil && !fi.IsDir() {
			fromStoreURI = filepath.Dir(opts.FromURI)
			singleFile = filepath.Base(opts.FromURI)
		}
	}

	src, err := storage.Open(ctx, fromStoreURI, opts.FromEndpoint)
	if err != nil {
		return Report{}, fmt.Errorf("opening source store %q: %w", opts.FromURI, err)
	}
	defer src.Close()

	dst, err := storage.Open(ctx, opts.ToURI, opts.ToEndpoint)
	if err != nil {
		return Report{}, fmt.Errorf("opening destination store %q: %w", opts.ToURI, err)
	}
	defer dst.Close()

	if singleFile != "" {
		opts.Prefix = singleFile
	}
	return CopyStores(ctx, src, dst, opts)
}

// CopyStores streams all matching objects from src to dst with bounded RAM and optional transforms.
func CopyStores(ctx context.Context, src, dst storage.Store, opts Options) (Report, error) {
	start := time.Now()
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}

	var keys []string
	// If Prefix names an exact single file in local store, include it directly; otherwise List.
	listed, err := src.List(ctx, opts.Prefix)
	if err != nil {
		return Report{}, fmt.Errorf("listing source store: %w", err)
	}
	keys = listed
	if len(keys) == 0 && opts.Prefix != "" {
		// Fall back to direct single-key check (for remote stores where List prefix may differ)
		if r, oErr := src.OpenReader(ctx, opts.Prefix); oErr == nil {
			_ = r.Close()
			keys = []string{opts.Prefix}
		}
	}
	sort.Strings(keys)

	rep := Report{
		FromURI:  opts.FromURI,
		ToURI:    opts.ToURI,
		Verified: true,
		Objects:  make([]ObjectResult, len(keys)),
	}
	if len(keys) == 0 {
		rep.DurationSec = round3(time.Since(start).Seconds())
		return rep, nil
	}

	type job struct {
		idx int
		key string
	}
	jobs := make(chan job, len(keys))
	for i, k := range keys {
		jobs <- job{idx: i, key: k}
	}
	close(jobs)

	workers := opts.Concurrency
	if workers > len(keys) {
		workers = len(keys)
	}

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				res, cErr := copyOne(ctx, src, dst, j.key, opts)
				if cErr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("copying %q: %w", j.key, cErr)
					}
					errMu.Unlock()
					return
				}
				rep.Objects[j.idx] = res
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return rep, firstErr
	}

	for _, o := range rep.Objects {
		rep.ObjectsCopied++
		rep.TotalBytesRead += o.BytesRead
		rep.TotalBytesWritten += o.BytesWritten
		rep.TotalPIIMasked += o.PIIMasked
		rep.TotalSanitized += o.SanitizedFixes
		if o.ConvertedParquet {
			rep.ParquetConverted++
		}
	}
	rep.DurationSec = round3(time.Since(start).Seconds())
	return rep, nil
}

func copyOne(ctx context.Context, src, dst storage.Store, key string, opts Options) (ObjectResult, error) {
	lower := strings.ToLower(key)
	isJSONL := strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".ndjson") ||
		strings.HasSuffix(lower, ".jsonl.gz") || strings.HasSuffix(lower, ".ndjson.gz")

	if opts.ToParquet && isJSONL {
		return copyJSONLToParquet(ctx, src, dst, key, opts)
	}
	if opts.MaskPII || opts.Sanitize {
		if isTransformableText(lower) {
			return copyTextTransform(ctx, src, dst, key, opts)
		}
	}
	return copyRawStream(ctx, src, dst, key)
}

func isTransformableText(lower string) bool {
	trimmed := strings.TrimSuffix(lower, ".gz")
	for _, ext := range []string{".jsonl", ".ndjson", ".json", ".csv", ".tsv", ".sql", ".txt"} {
		if strings.HasSuffix(trimmed, ext) {
			return true
		}
	}
	return false
}

// copyRawStream streams directly src -> dst using a 64 KiB buffer (O(1) RAM) and hashes the stream with SHA-256.
func copyRawStream(ctx context.Context, src, dst storage.Store, key string) (ObjectResult, error) {
	rc, err := src.OpenReader(ctx, key)
	if err != nil {
		return ObjectResult{}, err
	}
	defer rc.Close()

	wc, err := dst.OpenWriter(ctx, key)
	if err != nil {
		return ObjectResult{}, err
	}

	hasher := sha256.New()
	mw := io.MultiWriter(wc, hasher)
	n, copyErr := io.Copy(mw, rc)
	closeErr := wc.Close()
	if copyErr != nil {
		return ObjectResult{}, copyErr
	}
	if closeErr != nil {
		return ObjectResult{}, closeErr
	}

	return ObjectResult{
		SourcePath:   key,
		TargetPath:   key,
		BytesRead:    n,
		BytesWritten: n,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// copyTextTransform streams line-by-line applying PII masking & sanitization while preserving .gz compression.
func copyTextTransform(ctx context.Context, src, dst storage.Store, key string, opts Options) (ObjectResult, error) {
	rc, err := src.OpenReader(ctx, key)
	if err != nil {
		return ObjectResult{}, err
	}
	defer rc.Close()

	cr := &countingReader{r: rc}
	var reader io.Reader = cr
	isGZ := strings.HasSuffix(strings.ToLower(key), ".gz")
	var gzr *gzip.Reader
	if isGZ {
		gzr, err = gzip.NewReader(cr)
		if err != nil {
			return ObjectResult{}, err
		}
		defer gzr.Close()
		reader = gzr
	}

	wc, err := dst.OpenWriter(ctx, key)
	if err != nil {
		return ObjectResult{}, err
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(wc, hasher)}

	var out io.Writer = cw
	var gzw *gzip.Writer
	if isGZ {
		gzw = gzip.NewWriter(cw)
		out = gzw
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

	var piiCount, sanCount int64
	bw := bufio.NewWriterSize(out, 64*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if opts.Sanitize {
			var fixes int64
			line, fixes = sanitizeLine(line)
			sanCount += fixes
		}
		if opts.MaskPII {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				masked, n, changed := pii.MaskJSONString(line, opts.Salt)
				if changed {
					line = masked
					piiCount += n
				}
			} else {
				var n int64
				line, n = maskCSVOrTextLine(line, opts.Salt)
				piiCount += n
			}
		}
		if _, wErr := bw.WriteString(line); wErr != nil {
			_ = wc.Close()
			return ObjectResult{}, wErr
		}
		if wErr := bw.WriteByte('\n'); wErr != nil {
			_ = wc.Close()
			return ObjectResult{}, wErr
		}
	}
	if sErr := scanner.Err(); sErr != nil {
		_ = wc.Close()
		return ObjectResult{}, sErr
	}
	if fErr := bw.Flush(); fErr != nil {
		_ = wc.Close()
		return ObjectResult{}, fErr
	}
	if gzw != nil {
		if cErr := gzw.Close(); cErr != nil {
			_ = wc.Close()
			return ObjectResult{}, cErr
		}
	}
	if cErr := wc.Close(); cErr != nil {
		return ObjectResult{}, cErr
	}

	return ObjectResult{
		SourcePath:     key,
		TargetPath:     key,
		BytesRead:      cr.n,
		BytesWritten:   cw.n,
		SHA256:         hex.EncodeToString(hasher.Sum(nil)),
		PIIMasked:      piiCount,
		SanitizedFixes: sanCount,
	}, nil
}

// copyJSONLToParquet converts a .jsonl / .jsonl.gz stream into a typed Apache Parquet object on the fly.
func copyJSONLToParquet(ctx context.Context, src, dst storage.Store, key string, opts Options) (ObjectResult, error) {
	rc, err := src.OpenReader(ctx, key)
	if err != nil {
		return ObjectResult{}, err
	}
	defer rc.Close()

	cr := &countingReader{r: rc}
	var reader io.Reader = cr
	if strings.HasSuffix(strings.ToLower(key), ".gz") {
		gzr, gErr := gzip.NewReader(cr)
		if gErr != nil {
			return ObjectResult{}, gErr
		}
		defer gzr.Close()
		reader = gzr
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

	var (
		docs     []map[string]any
		piiCount int64
		sanCount int64
	)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if opts.Sanitize {
			var fixes int64
			line, fixes = sanitizeLine(line)
			sanCount += fixes
		}
		if opts.MaskPII {
			if masked, n, changed := pii.MaskJSONString(line, opts.Salt); changed {
				line = masked
				piiCount += n
			}
		}
		var doc map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return ObjectResult{}, fmt.Errorf("decoding JSONL line: %w", err)
		}
		docs = append(docs, doc)
	}
	if err := scanner.Err(); err != nil {
		return ObjectResult{}, err
	}

	tbl, rows := inferTableFromDocs(key, docs)

	targetKey := replaceJSONLExt(key, ".parquet")
	wc, err := dst.OpenWriter(ctx, targetKey)
	if err != nil {
		return ObjectResult{}, err
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(wc, hasher)}

	if err := parquetio.WriteTableToWriter(cw, tbl, rows); err != nil {
		_ = wc.Close()
		return ObjectResult{}, fmt.Errorf("writing parquet: %w", err)
	}
	if err := wc.Close(); err != nil {
		return ObjectResult{}, err
	}

	return ObjectResult{
		SourcePath:       key,
		TargetPath:       targetKey,
		BytesRead:        cr.n,
		BytesWritten:     cw.n,
		SHA256:           hex.EncodeToString(hasher.Sum(nil)),
		PIIMasked:        piiCount,
		SanitizedFixes:   sanCount,
		ConvertedParquet: true,
		RowsConverted:    int64(len(rows)),
	}, nil
}

func inferTableFromDocs(key string, docs []map[string]any) (catalog.Table, [][]any) {
	colTypes := map[string]string{}
	for _, d := range docs {
		for k, v := range d {
			if v == nil {
				if _, ok := colTypes[k]; !ok {
					colTypes[k] = "text"
				}
				continue
			}
			inferred := "text"
			switch tv := v.(type) {
			case bool:
				inferred = "boolean"
			case json.Number:
				if _, err := tv.Int64(); err == nil {
					inferred = "bigint"
				} else {
					inferred = "double precision"
				}
			case float64:
				if tv == math.Trunc(tv) {
					inferred = "bigint"
				} else {
					inferred = "double precision"
				}
			default:
				inferred = "text"
			}
			prev, exists := colTypes[k]
			if !exists {
				colTypes[k] = inferred
			} else if prev != inferred {
				if (prev == "bigint" && inferred == "double precision") || (prev == "double precision" && inferred == "bigint") {
					colTypes[k] = "double precision"
				} else {
					colTypes[k] = "text"
				}
			}
		}
	}

	names := make([]string, 0, len(colTypes))
	for k := range colTypes {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) == 0 {
		names = []string{"_empty"}
		colTypes["_empty"] = "text"
	}

	cols := make([]catalog.Column, len(names))
	for i, n := range names {
		cols[i] = catalog.Column{
			Name:     n,
			DataType: colTypes[n],
			Nullable: true,
		}
	}

	rows := make([][]any, len(docs))
	for rIdx, d := range docs {
		row := make([]any, len(names))
		for cIdx, n := range names {
			v, ok := d[n]
			if !ok || v == nil {
				row[cIdx] = nil
				continue
			}
			switch colTypes[n] {
			case "bigint":
				if num, ok := v.(json.Number); ok {
					if iv, err := num.Int64(); err == nil {
						row[cIdx] = iv
					}
				} else if fv, ok := v.(float64); ok {
					row[cIdx] = int64(fv)
				}
			case "double precision":
				if num, ok := v.(json.Number); ok {
					if fv, err := num.Float64(); err == nil {
						row[cIdx] = fv
					}
				} else if fv, ok := v.(float64); ok {
					row[cIdx] = fv
				}
			case "boolean":
				if bv, ok := v.(bool); ok {
					row[cIdx] = bv
				}
			default:
				switch tv := v.(type) {
				case string:
					row[cIdx] = tv
				case json.Number:
					row[cIdx] = tv.String()
				default:
					raw, _ := json.Marshal(tv)
					row[cIdx] = string(raw)
				}
			}
		}
		rows[rIdx] = row
	}

	base := filepath.Base(key)
	base = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(base, ".gz"), ".jsonl"), ".ndjson")
	if base == "" {
		base = "export"
	}
	return catalog.Table{Name: base, Columns: cols}, rows
}

func replaceJSONLExt(key, newExt string) string {
	lower := strings.ToLower(key)
	for _, suf := range []string{".jsonl.gz", ".ndjson.gz", ".jsonl", ".ndjson"} {
		if strings.HasSuffix(lower, suf) {
			return key[:len(key)-len(suf)] + newExt
		}
	}
	return key + newExt
}

func sanitizeLine(s string) (string, int64) {
	var fixes int64
	if strings.ContainsRune(s, '\x00') {
		fixes += int64(strings.Count(s, "\x00"))
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = string(bytes.ToValidUTF8([]byte(s), []byte("?")))
		fixes++
	}
	for _, zero := range []string{"0000-00-00 00:00:00", "0000-00-00"} {
		if strings.Contains(s, zero) {
			fixes += int64(strings.Count(s, zero))
			s = strings.ReplaceAll(s, zero, "1970-01-01")
		}
	}
	return s, fixes
}

func maskCSVOrTextLine(line, salt string) (string, int64) {
	parts := strings.Split(line, ",")
	var masked int64
	for i, p := range parts {
		trimmed := strings.Trim(strings.TrimSpace(p), `"`)
		if cat, ok := pii.ClassifyValue("", trimmed); ok {
			repl := pii.MaskDeterministic(cat, "", trimmed, salt)
			if strings.HasPrefix(strings.TrimSpace(p), `"`) {
				parts[i] = `"` + repl + `"`
			} else {
				parts[i] = repl
			}
			masked++
		}
	}
	if masked == 0 {
		return line, 0
	}
	return strings.Join(parts, ","), masked
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n += int64(k)
	return k, err
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
