package storage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestS3StoreSigV4PutGetAndListObjectsV2(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	var sawSigV4 bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
			mu.Lock()
			sawSigV4 = true
			mu.Unlock()
		}
		path := strings.TrimPrefix(r.URL.Path, "/mig-bkt")
		key := strings.TrimPrefix(path, "/")

		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = b
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				pref := r.URL.Query().Get("prefix")
				var xmlBuf strings.Builder
				xmlBuf.WriteString(`<ListBucketResult>`)
				mu.Lock()
				for k := range objects {
					if strings.HasPrefix(k, pref) {
						fmt.Fprintf(&xmlBuf, `<Contents><Key>%s</Key></Contents>`, k)
					}
				}
				mu.Unlock()
				xmlBuf.WriteString(`</ListBucketResult>`)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(xmlBuf.String()))
				return
			}
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	defer ts.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA_TEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECRET_TEST_KEY")
	t.Setenv("AWS_REGION", "us-west-2")

	ctx := context.Background()
	st, err := Open(ctx, "s3://mig-bkt/erp", ts.URL)
	if err != nil {
		t.Fatalf("storage.Open(s3://) failed: %v", err)
	}
	defer st.Close()

	if err := st.WriteBytes(ctx, "shards/orders/part-00000.jsonl.gz", []byte("hello-s3-payload")); err != nil {
		t.Fatalf("S3 WriteBytes failed: %v", err)
	}
	got, err := st.ReadBytes(ctx, "shards/orders/part-00000.jsonl.gz")
	if err != nil || string(got) != "hello-s3-payload" {
		t.Fatalf("S3 ReadBytes mismatch: %q (%v)", string(got), err)
	}
	keys, err := st.List(ctx, "shards/orders")
	if err != nil || len(keys) != 1 || keys[0] != "shards/orders/part-00000.jsonl.gz" {
		t.Fatalf("S3 List mismatch: %v (%v)", keys, err)
	}
	if !sawSigV4 {
		t.Fatalf("expected AWS4-HMAC-SHA256 Authorization header on S3 requests")
	}
}

func TestAzureBlobStorePutGetAndListBlobs(t *testing.T) {
	var mu sync.Mutex
	blobs := make(map[string][]byte)
	var sawBlockBlob, sawBearer bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-ms-blob-type") == "BlockBlob" {
			mu.Lock()
			sawBlockBlob = true
			mu.Unlock()
		}
		if r.Header.Get("Authorization") == "Bearer entra-test-token" {
			mu.Lock()
			sawBearer = true
			mu.Unlock()
		}
		path := strings.TrimPrefix(r.URL.Path, "/backups")
		key := strings.TrimPrefix(path, "/")

		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			blobs[key] = b
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if r.URL.Query().Get("comp") == "list" {
				pref := r.URL.Query().Get("prefix")
				var xmlBuf strings.Builder
				xmlBuf.WriteString(`<EnumerationResults><Blobs>`)
				mu.Lock()
				for k := range blobs {
					if strings.HasPrefix(k, pref) {
						fmt.Fprintf(&xmlBuf, `<Blob><Name>%s</Name></Blob>`, k)
					}
				}
				mu.Unlock()
				xmlBuf.WriteString(`</Blobs></EnumerationResults>`)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(xmlBuf.String()))
				return
			}
			mu.Lock()
			data, ok := blobs[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	defer ts.Close()

	t.Setenv("AZURE_STORAGE_BEARER_TOKEN", "entra-test-token")

	ctx := context.Background()
	st, err := Open(ctx, "azblob://myacct/backups/prod", ts.URL)
	if err != nil {
		t.Fatalf("storage.Open(azblob://) failed: %v", err)
	}
	defer st.Close()

	if err := st.WriteBytes(ctx, "manifest.json", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("Azure WriteBytes failed: %v", err)
	}
	got, err := st.ReadBytes(ctx, "manifest.json")
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("Azure ReadBytes mismatch: %q (%v)", string(got), err)
	}
	list, err := st.List(ctx, "")
	if err != nil || len(list) != 1 || list[0] != "manifest.json" {
		t.Fatalf("Azure List mismatch: %v (%v)", list, err)
	}
	if !sawBlockBlob || !sawBearer {
		t.Fatalf("expected x-ms-blob-type=BlockBlob and Bearer auth headers")
	}
}

func TestS3MultipartAndAzurePutBlockStreamingBoundedRAM(t *testing.T) {
	// 1. S3 Multipart Upload with tiny 32-byte PartSize -> verifies CreateMultipartUpload + 3 UploadPart + CompleteMultipartUpload
	var mu sync.Mutex
	s3Parts := map[string][]byte{}
	var s3Completed bool
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		if r.Method == http.MethodPost && q.Has("uploads") {
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>`))
			return
		}
		if r.Method == http.MethodPut && q.Get("uploadId") == "up-123" {
			b, _ := io.ReadAll(r.Body)
			s3Parts[q.Get("partNumber")] = b
			w.Header().Set("ETag", `"etag-`+q.Get("partNumber")+`"`)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodPost && q.Get("uploadId") == "up-123" {
			s3Completed = true
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3Srv.Close()

	s3st, _ := NewS3Store("big-bkt", "p", s3Srv.URL)
	s3st.PartSize = 32
	wc, _ := s3st.OpenWriter(context.Background(), "huge.bin")
	_, _ = wc.Write([]byte(strings.Repeat("A", 32) + strings.Repeat("B", 32) + "TAIL"))
	if err := wc.Close(); err != nil {
		t.Fatalf("S3 multipart Close failed: %v", err)
	}
	if !s3Completed || len(s3Parts) != 3 || string(s3Parts["3"]) != "TAIL" {
		t.Fatalf("expected 3 S3 multipart chunks completed, got completed=%v parts=%d", s3Completed, len(s3Parts))
	}

	// 2. Azure Put Block + Put Block List with tiny 32-byte BlockSize
	azBlocks := map[string][]byte{}
	var azCommitted bool
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		if q.Get("comp") == "block" {
			b, _ := io.ReadAll(r.Body)
			azBlocks[q.Get("blockid")] = b
			w.WriteHeader(http.StatusCreated)
			return
		}
		if q.Get("comp") == "blocklist" {
			azCommitted = true
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer azSrv.Close()

	azst, _ := NewAzureBlobStore("acct", "cont", "p", azSrv.URL)
	azst.BlockSize = 32
	awc, _ := azst.OpenWriter(context.Background(), "huge.bin")
	_, _ = awc.Write([]byte(strings.Repeat("X", 32) + strings.Repeat("Y", 32) + "END"))
	if err := awc.Close(); err != nil {
		t.Fatalf("Azure block Close failed: %v", err)
	}
	if !azCommitted || len(azBlocks) != 3 {
		t.Fatalf("expected 3 Azure PutBlock chunks + PutBlockList commit, got committed=%v blocks=%d", azCommitted, len(azBlocks))
	}
}
