package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestLocalStoreAndParseGCSURI(t *testing.T) {
	b, p, ok := ParseGCSURI("gs://my-mig-bucket/prod/2026-12/")
	if !ok || b != "my-mig-bucket" || p != "prod/2026-12" {
		t.Fatalf("unexpected ParseGCSURI: b=%q p=%q ok=%v", b, p, ok)
	}
	if _, _, ok := ParseGCSURI("./local-dir"); ok {
		t.Fatal("local path should not parse as GCS")
	}

	st, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.WriteBytes(ctx, "shards/orders/part-00000.jsonl.gz", []byte("hello-local")); err != nil {
		t.Fatal(err)
	}
	got, err := st.ReadBytes(ctx, "shards/orders/part-00000.jsonl.gz")
	if err != nil || string(got) != "hello-local" {
		t.Fatalf("LocalStore read mismatch: %q err=%v", string(got), err)
	}
	list, err := st.List(ctx, "shards")
	if err != nil || len(list) != 1 || list[0] != "shards/orders/part-00000.jsonl.gz" {
		t.Fatalf("LocalStore list mismatch: %v err=%v", list, err)
	}
}

// TestGCSStoreAgainstFakeHTTPServer exercises the real cloud.google.com/go/storage SDK
// upload, download, and object listing paths completely offline!
func TestGCSStoreAgainstFakeHTTPServer(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// Upload endpoint (multipart or simple media upload)
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/upload/storage/v1/b/") {
			name := r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			ct := r.Header.Get("Content-Type")
			if strings.Contains(strings.ToLower(ct), "multipart/") {
				if _, bnd, found := strings.Cut(ct, "boundary="); found {
					bnd = strings.Trim(bnd, `"`)
					parts := bytes.Split(raw, []byte("--"+bnd))
					for _, part := range parts {
						if bytes.Contains(part, []byte("application/json")) {
							if _, body, ok := bytes.Cut(part, []byte("\r\n\r\n")); ok {
								var meta struct {
									Name string `json:"name"`
								}
								_ = json.Unmarshal(bytes.TrimSpace(body), &meta)
								if meta.Name != "" {
									name = meta.Name
								}
							}
						} else if bytes.Contains(part, []byte("Content-Type:")) {
							if _, body, ok := bytes.Cut(part, []byte("\r\n\r\n")); ok {
								raw = bytes.TrimSuffix(body, []byte("\r\n"))
							}
						}
					}
				}
			}
			objects[name] = append([]byte(nil), raw...)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "bucket": "test-bucket", "size": strconv.Itoa(len(raw))})
			return
		}

		// List objects endpoint: GET /b/{bucket}/o
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/o") {
			prefix := r.URL.Query().Get("prefix")
			items := []map[string]any{}
			for k, v := range objects {
				if strings.HasPrefix(k, prefix) {
					items = append(items, map[string]any{"name": k, "bucket": "test-bucket", "size": strconv.Itoa(len(v))})
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
			return
		}

		// Download object endpoint: GET /b/{bucket}/o/{object} or /{bucket}/{object}
		if r.Method == http.MethodGet {
			var objName string
			if idx := strings.Index(r.URL.Path, "/o/"); idx >= 0 {
				objName, _ = url.PathUnescape(r.URL.Path[idx+3:])
			} else {
				trimmed := strings.TrimPrefix(r.URL.Path, "/")
				_, objName, _ = strings.Cut(trimmed, "/")
			}
			if data, ok := objects[objName]; ok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	ctx := context.Background()
	st, err := NewGCSStore(ctx, "test-bucket", "bundles/prod", srv.URL)
	if err != nil {
		t.Fatalf("NewGCSStore failed: %v", err)
	}
	defer st.Close()

	if err := st.WriteBytes(ctx, "manifest.json", []byte(`{"formatVersion":"csdp/v1"}`)); err != nil {
		t.Fatalf("GCS WriteBytes failed: %v", err)
	}
	if loc := st.Location("manifest.json"); loc != "gs://test-bucket/bundles/prod/manifest.json" {
		t.Fatalf("unexpected Location: %q", loc)
	}
	got, err := st.ReadBytes(ctx, "manifest.json")
	if err != nil || string(got) != `{"formatVersion":"csdp/v1"}` {
		t.Fatalf("GCS ReadBytes mismatch: got=%q err=%v", string(got), err)
	}
	listed, err := st.List(ctx, "")
	if err != nil || len(listed) != 1 || listed[0] != "manifest.json" {
		t.Fatalf("GCS List mismatch: %v err=%v", listed, err)
	}
}
