package cloudcp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/aBITnav/csql-data/internal/parquetio"
)

func TestCopyMaskPIISanitizeAndParquet(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	dstMasked := t.TempDir()
	dstParquet := t.TempDir()

	// Write a JSONL file containing PII + NUL byte + MySQL zero date
	jsonlContent := "{\"id\":1,\"email\":\"alice@example.com\",\"ssn\":\"123-45-6789\",\"created\":\"0000-00-00\",\"note\":\"hi\\u0000world\",\"amount\":42.5}\n" +
		"{\"id\":2,\"email\":\"bob@example.com\",\"ssn\":\"987-65-4321\",\"created\":\"2026-01-01\",\"note\":\"clean\",\"amount\":19.0}\n"
	if err := os.WriteFile(filepath.Join(srcDir, "users.jsonl"), []byte(jsonlContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Write a gzipped JSONL file too
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte("{\"id\":10,\"email\":\"carol@corp.io\",\"active\":true}\n"))
	_ = gzw.Close()
	if err := os.WriteFile(filepath.Join(srcDir, "events.jsonl.gz"), gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Copy with --mask-pii and --sanitize
	rep, err := Copy(ctx, Options{
		FromURI:  srcDir,
		ToURI:    dstMasked,
		MaskPII:  true,
		Sanitize: true,
		Salt:     "unit-test-salt",
	})
	if err != nil {
		t.Fatalf("Copy mask/sanitize failed: %v", err)
	}
	if rep.ObjectsCopied != 2 || !rep.Verified {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.TotalPIIMasked == 0 || rep.TotalSanitized == 0 {
		t.Fatalf("expected PII masked and sanitization fixes, got %+v", rep)
	}

	maskedRaw, err := os.ReadFile(filepath.Join(dstMasked, "users.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(maskedRaw)
	if strings.Contains(s, "alice@example.com") || strings.Contains(s, "123-45-6789") {
		t.Fatalf("PII leaked into masked destination: %s", s)
	}
	if strings.Contains(s, "0000-00-00") {
		t.Fatalf("zero date not sanitized: %s", s)
	}

	// Verify gzipped file remained valid gzip and masked
	gzData, err := os.ReadFile(filepath.Join(dstMasked, "events.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		t.Fatalf("output .gz corrupted: %v", err)
	}
	unpacked, _ := io.ReadAll(gzr)
	_ = gzr.Close()
	if strings.Contains(string(unpacked), "carol@corp.io") {
		t.Fatalf("PII leaked inside gzipped output: %s", string(unpacked))
	}

	// 2. Copy with --to-parquet + --mask-pii
	pqRep, err := Copy(ctx, Options{
		FromURI:   srcDir,
		ToURI:     dstParquet,
		MaskPII:   true,
		Sanitize:  true,
		ToParquet: true,
		Salt:      "unit-test-salt",
	})
	if err != nil {
		t.Fatalf("Copy --to-parquet failed: %v", err)
	}
	if pqRep.ParquetConverted != 2 {
		t.Fatalf("expected 2 parquet files converted, got %+v", pqRep)
	}

	pqBytes, err := os.ReadFile(filepath.Join(dstParquet, "users.parquet"))
	if err != nil {
		t.Fatalf("expected users.parquet: %v", err)
	}
	var rowCount int64
	var gotCols []string
	_, err = parquetio.ReadParquetRows(bytes.NewReader(pqBytes), 100, func(cols []string, rows [][]any) error {
		gotCols = cols
		rowCount += int64(len(rows))
		return nil
	})
	if err != nil {
		t.Fatalf("reading generated parquet failed: %v", err)
	}
	if rowCount != 2 || len(gotCols) < 5 {
		t.Fatalf("unexpected parquet contents: cols=%v rows=%d", gotCols, rowCount)
	}
}

func TestMultiCloudS3ToAzureStreamingCopy(t *testing.T) {
	ctx := context.Background()
	t.Setenv("AWS_ACCESS_KEY_ID", "testkey")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "testsecret")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AZURE_STORAGE_KEY", "dGVzdGtleQ==")

	var s3Mu sync.Mutex
	s3Objects := map[string][]byte{
		"exports/orders.jsonl": []byte("{\"order_id\":1,\"email\":\"buyer@shop.com\",\"total\":99}\n"),
	}

	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3Mu.Lock()
		defer s3Mu.Unlock()
		if r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			type obj struct {
				Key string `xml:"Key"`
			}
			type listResp struct {
				XMLName  xml.Name `xml:"ListBucketResult"`
				Contents []obj    `xml:"Contents"`
			}
			var lr listResp
			for k := range s3Objects {
				if strings.HasPrefix(k, prefix) {
					lr.Contents = append(lr.Contents, obj{Key: k})
				}
			}
			sort.Slice(lr.Contents, func(i, j int) bool { return lr.Contents[i].Key < lr.Contents[j].Key })
			_ = xml.NewEncoder(w).Encode(lr)
			return
		}
		// path is /<bucket>/<key>
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			b, ok := s3Objects[parts[1]]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
			return
		}
		http.Error(w, "unsupported", http.StatusMethodNotAllowed)
	}))
	defer s3Srv.Close()

	var azMu sync.Mutex
	azBlocks := map[string]map[string][]byte{}
	azBlobs := map[string][]byte{}
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		azMu.Lock()
		defer azMu.Unlock()
		comp := r.URL.Query().Get("comp")
		key := strings.TrimPrefix(r.URL.Path, "/acct/container/")
		switch {
		case r.Method == http.MethodPut && comp == "block":
			bid := r.URL.Query().Get("blockid")
			data, _ := io.ReadAll(r.Body)
			if azBlocks[key] == nil {
				azBlocks[key] = map[string][]byte{}
			}
			azBlocks[key][bid] = data
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut && comp == "blocklist":
			raw, _ := io.ReadAll(r.Body)
			var bl struct {
				Latest []string `xml:"Latest"`
			}
			_ = xml.Unmarshal(raw, &bl)
			var buf bytes.Buffer
			for _, id := range bl.Latest {
				buf.Write(azBlocks[key][id])
			}
			azBlobs[key] = buf.Bytes()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			azBlobs[key] = data
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "unsupported", http.StatusMethodNotAllowed)
		}
	}))
	defer azSrv.Close()

	rep, err := Copy(ctx, Options{
		FromURI:      "s3://src-bucket/exports",
		ToURI:        "az://acct/container/staged",
		FromEndpoint: s3Srv.URL,
		ToEndpoint:   azSrv.URL,
		MaskPII:      true,
		Salt:         "multicloud",
	})
	if err != nil {
		t.Fatalf("multi-cloud S3->Azure copy failed: %v", err)
	}
	if rep.ObjectsCopied != 1 || rep.TotalPIIMasked == 0 || !rep.Verified {
		t.Fatalf("unexpected multi-cloud copy report: %+v", rep)
	}
	got := string(azBlobs["staged/orders.jsonl"])
	if got == "" || strings.Contains(got, "buyer@shop.com") {
		t.Fatalf("expected masked JSONL in Azure blob, got %q", got)
	}
}
