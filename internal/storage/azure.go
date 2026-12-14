package storage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// ParseAzureURI parses:
//   - `az://container/optional/prefix` (uses AZURE_STORAGE_ACCOUNT env var)
//   - `azblob://account/container/optional/prefix`
func ParseAzureURI(raw string) (account, container, prefix string, ok bool) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "azblob://") {
		rest := s[len("azblob://"):]
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", "", "", false
		}
		pref := ""
		if len(parts) == 3 {
			pref = strings.Trim(parts[2], "/")
		}
		return parts[0], parts[1], pref, true
	}
	if strings.HasPrefix(low, "az://") {
		rest := s[len("az://"):]
		cont, pref, _ := strings.Cut(rest, "/")
		if cont == "" {
			return "", "", "", false
		}
		acct := os.Getenv("AZURE_STORAGE_ACCOUNT")
		if acct == "" {
			acct = "devstoreaccount1"
		}
		return acct, cont, strings.Trim(pref, "/"), true
	}
	return "", "", "", false
}

// AzureBlobStore implements Store over Azure Blob Storage (or Azurite emulator) using REST API
// with Entra ID Bearer token (`AZURE_STORAGE_BEARER_TOKEN`) or SAS token (`AZURE_STORAGE_SAS_TOKEN`).
type AzureBlobStore struct {
	Account     string
	Container   string
	Prefix      string
	Endpoint    string // optional override e.g. http://127.0.0.1:10000/devstoreaccount1
	SASToken    string
	BearerToken string
	BlockSize   int // Put Block chunk size for bounded-RAM streaming (default 8 MiB)
	Client      *http.Client
}

// NewAzureBlobStore initializes an AzureBlobStore using standard Azure environment variables.
func NewAzureBlobStore(account, container, prefix, customEndpoint string) (*AzureBlobStore, error) {
	ep := strings.TrimSpace(customEndpoint)
	if ep == "" {
		ep = strings.TrimSpace(os.Getenv("AZURE_STORAGE_ENDPOINT"))
	}
	return &AzureBlobStore{
		Account:     account,
		Container:   container,
		Prefix:      strings.Trim(prefix, "/"),
		Endpoint:    strings.TrimRight(ep, "/"),
		SASToken:    strings.TrimPrefix(strings.TrimSpace(os.Getenv("AZURE_STORAGE_SAS_TOKEN")), "?"),
		BearerToken: strings.TrimSpace(os.Getenv("AZURE_STORAGE_BEARER_TOKEN")),
		BlockSize:   8 * 1024 * 1024, // 8 MiB Put Block streaming
		Client:      &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

func (a *AzureBlobStore) blobPath(rel string) string {
	clean := strings.TrimLeft(path.Clean("/"+rel), "/")
	if a.Prefix == "" {
		return clean
	}
	if clean == "" || clean == "." {
		return a.Prefix
	}
	return a.Prefix + "/" + clean
}

func (a *AzureBlobStore) baseURL() string {
	if a.Endpoint != "" {
		return fmt.Sprintf("%s/%s", a.Endpoint, a.Container)
	}
	return fmt.Sprintf("https://%s.blob.core.windows.net/%s", a.Account, a.Container)
}

func (a *AzureBlobStore) withAuth(req *http.Request) {
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	if a.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.BearerToken)
	}
}

func (a *AzureBlobStore) appendSAS(rawURL string) string {
	if a.SASToken == "" {
		return rawURL
	}
	if strings.Contains(rawURL, "?") {
		return rawURL + "&" + a.SASToken
	}
	return rawURL + "?" + a.SASToken
}

func (a *AzureBlobStore) Location(relPath string) string {
	return fmt.Sprintf("azblob://%s/%s/%s", a.Account, a.Container, a.blobPath(relPath))
}

func (a *AzureBlobStore) OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error) {
	bs := a.BlockSize
	if bs <= 0 {
		bs = 8 * 1024 * 1024
	}
	return &blockAzureWriter{ctx: ctx, store: a, relPath: relPath, blockSize: bs}, nil
}

type blockAzureWriter struct {
	ctx       context.Context
	store     *AzureBlobStore
	relPath   string
	blockSize int
	buf       bytes.Buffer
	blockIDs  []string
}

func (w *blockAzureWriter) Write(p []byte) (int, error) {
	n, _ := w.buf.Write(p)
	for w.buf.Len() >= w.blockSize {
		chunk := make([]byte, w.blockSize)
		_, _ = w.buf.Read(chunk)
		if err := w.flushBlock(chunk); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (w *blockAzureWriter) flushBlock(chunk []byte) error {
	blockID := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("blk-%06d", len(w.blockIDs)+1)))
	if err := w.store.putBlock(w.ctx, w.relPath, blockID, chunk); err != nil {
		return err
	}
	w.blockIDs = append(w.blockIDs, blockID)
	return nil
}

func (w *blockAzureWriter) Close() error {
	if len(w.blockIDs) == 0 {
		return w.store.WriteBytes(w.ctx, w.relPath, w.buf.Bytes())
	}
	if w.buf.Len() > 0 {
		if err := w.flushBlock(w.buf.Bytes()); err != nil {
			return err
		}
		w.buf.Reset()
	}
	return w.store.putBlockList(w.ctx, w.relPath, w.blockIDs)
}

func (a *AzureBlobStore) putBlock(ctx context.Context, relPath, blockID string, chunk []byte) error {
	u := a.appendSAS(fmt.Sprintf("%s/%s?comp=block&blockid=%s", a.baseURL(), strings.TrimLeft(a.blobPath(relPath), "/"), url.QueryEscape(blockID)))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(chunk))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(chunk))
	a.withAuth(req)
	resp, err := a.Client.Do(req)
	if err != nil {
		return fmt.Errorf("azure PutBlock: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("azure PutBlock HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func (a *AzureBlobStore) putBlockList(ctx context.Context, relPath string, blockIDs []string) error {
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="utf-8"?><BlockList>`)
	for _, id := range blockIDs {
		fmt.Fprintf(&body, `<Latest>%s</Latest>`, id)
	}
	body.WriteString(`</BlockList>`)
	payload := []byte(body.String())

	u := a.appendSAS(fmt.Sprintf("%s/%s?comp=blocklist", a.baseURL(), strings.TrimLeft(a.blobPath(relPath), "/")))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(payload))
	a.withAuth(req)
	resp, err := a.Client.Do(req)
	if err != nil {
		return fmt.Errorf("azure PutBlockList: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("azure PutBlockList HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func (a *AzureBlobStore) WriteBytes(ctx context.Context, relPath string, data []byte) error {
	u := a.appendSAS(a.baseURL() + "/" + strings.TrimLeft(a.blobPath(relPath), "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	a.withAuth(req)
	resp, err := a.Client.Do(req)
	if err != nil {
		return fmt.Errorf("azure PUT %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("azure PUT %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (a *AzureBlobStore) OpenReader(ctx context.Context, relPath string) (io.ReadCloser, error) {
	u := a.appendSAS(a.baseURL() + "/" + strings.TrimLeft(a.blobPath(relPath), "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	a.withAuth(req)
	resp, err := a.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("azure GET %s: %w", u, err)
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("azure GET %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func (a *AzureBlobStore) ReadBytes(ctx context.Context, relPath string) ([]byte, error) {
	rc, err := a.OpenReader(ctx, relPath)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func (a *AzureBlobStore) List(ctx context.Context, prefix string) ([]string, error) {
	q := url.Values{}
	q.Set("restype", "container")
	q.Set("comp", "list")
	if fp := a.blobPath(prefix); fp != "" {
		q.Set("prefix", fp)
	}
	u := a.appendSAS(a.baseURL() + "?" + q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	a.withAuth(req)
	resp, err := a.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("azure LIST %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("azure LIST %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		Blobs struct {
			Blob []struct {
				Name string `xml:"Name"`
			} `xml:"Blob"`
		} `xml:"Blobs"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("parsing Azure ListBlobs XML: %w", err)
	}
	var out []string
	for _, b := range parsed.Blobs.Blob {
		name := b.Name
		if a.Prefix != "" {
			name = strings.TrimPrefix(name, a.Prefix+"/")
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func (a *AzureBlobStore) Close() error { return nil }
