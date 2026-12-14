package storage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	gcs "cloud.google.com/go/storage"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

// Store abstracts object reads/writes across local filesystem paths and Google Cloud Storage (`gs://bucket/prefix`).
type Store interface {
	OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error)
	OpenReader(ctx context.Context, relPath string) (io.ReadCloser, error)
	WriteBytes(ctx context.Context, relPath string, data []byte) error
	ReadBytes(ctx context.Context, relPath string) ([]byte, error)
	List(ctx context.Context, prefix string) ([]string, error)
	Location(relPath string) string
	Close() error
}

// ParseGCSURI parses `gs://bucket/optional/prefix` into (bucket, prefix, isGCS).
func ParseGCSURI(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "gs://") {
		return "", "", false
	}
	rest := s[5:]
	bucket, prefix, _ := strings.Cut(rest, "/")
	prefix = strings.Trim(prefix, "/")
	return bucket, prefix, bucket != ""
}

// IsRemoteURI returns true if raw points to a cloud object store (gs://, s3://, az://, azblob://).
func IsRemoteURI(raw string) bool {
	if _, _, ok := ParseGCSURI(raw); ok {
		return true
	}
	if _, _, ok := ParseS3URI(raw); ok {
		return true
	}
	if _, _, _, ok := ParseAzureURI(raw); ok {
		return true
	}
	return false
}

// Open returns a GCSStore (`gs://`), S3Store (`s3://`), AzureBlobStore (`az://` / `azblob://`), or LocalStore.
func Open(ctx context.Context, baseURI string, customEndpoint string) (Store, error) {
	if bucket, prefix, isGCS := ParseGCSURI(baseURI); isGCS {
		return NewGCSStore(ctx, bucket, prefix, customEndpoint)
	}
	if bucket, prefix, isS3 := ParseS3URI(baseURI); isS3 {
		return NewS3Store(bucket, prefix, customEndpoint)
	}
	if acct, container, prefix, isAz := ParseAzureURI(baseURI); isAz {
		return NewAzureBlobStore(acct, container, prefix, customEndpoint)
	}
	return NewLocalStore(baseURI)
}

// LocalStore implements Store over the local filesystem.
type LocalStore struct {
	BaseDir string
}

// NewLocalStore initializes a local filesystem Store.
func NewLocalStore(baseDir string) (*LocalStore, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, err
	}
	return &LocalStore{BaseDir: baseDir}, nil
}

func (l *LocalStore) full(rel string) string {
	return filepath.Join(l.BaseDir, filepath.FromSlash(strings.TrimLeft(rel, "/")))
}

func (l *LocalStore) OpenWriter(_ context.Context, relPath string) (io.WriteCloser, error) {
	p := l.full(relPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	return os.Create(p)
}

func (l *LocalStore) OpenReader(_ context.Context, relPath string) (io.ReadCloser, error) {
	return os.Open(l.full(relPath))
}

func (l *LocalStore) WriteBytes(_ context.Context, relPath string, data []byte) error {
	p := l.full(relPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (l *LocalStore) ReadBytes(_ context.Context, relPath string) ([]byte, error) {
	return os.ReadFile(l.full(relPath))
}

func (l *LocalStore) List(_ context.Context, prefix string) ([]string, error) {
	root := l.full(prefix)
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(l.BaseDir, p)
		if rErr == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func (l *LocalStore) Location(relPath string) string {
	return l.full(relPath)
}

func (l *LocalStore) Close() error { return nil }

// GCSStore streams objects directly to/from Google Cloud Storage using resumable chunked uploads
// (designed for multi-hundred-GB and 1TB+ dumps without local scratch disk exhaustion).
type GCSStore struct {
	Bucket string
	Prefix string
	client *gcs.Client
}

// NewGCSStore opens an authenticated Google Cloud Storage Store. Pass a custom gcsEndpoint (or
// CSQL_GCS_ENDPOINT env var) to target a local fake-GCS emulator in offline CI tests.
func NewGCSStore(ctx context.Context, bucket, prefix, endpoint string) (*GCSStore, error) {
	if bucket == "" {
		return nil, fmt.Errorf("GCS bucket name cannot be empty")
	}
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("CSQL_GCS_ENDPOINT"))
	}

	var opts []option.ClientOption
	if endpoint != "" {
		opts = append(opts, option.WithEndpoint(endpoint), option.WithoutAuthentication(), option.WithHTTPClient(http.DefaultClient))
	}
	cli, err := gcs.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("initializing Google Cloud Storage client: %w", err)
	}
	return &GCSStore{
		Bucket: bucket,
		Prefix: strings.Trim(prefix, "/"),
		client: cli,
	}, nil
}

func (g *GCSStore) objName(relPath string) string {
	rel := strings.TrimLeft(filepath.ToSlash(relPath), "/")
	if g.Prefix == "" {
		return rel
	}
	if rel == "" {
		return g.Prefix
	}
	return g.Prefix + "/" + rel
}

func (g *GCSStore) OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error) {
	w := g.client.Bucket(g.Bucket).Object(g.objName(relPath)).NewWriter(ctx)
	w.ChunkSize = 16 * 1024 * 1024 // 16 MiB resumable chunks for high-throughput 1TB+ streaming
	return w, nil
}

func (g *GCSStore) OpenReader(ctx context.Context, relPath string) (io.ReadCloser, error) {
	return g.client.Bucket(g.Bucket).Object(g.objName(relPath)).NewReader(ctx)
}

func (g *GCSStore) WriteBytes(ctx context.Context, relPath string, data []byte) error {
	w, err := g.OpenWriter(ctx, relPath)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func (g *GCSStore) ReadBytes(ctx context.Context, relPath string) ([]byte, error) {
	r, err := g.OpenReader(ctx, relPath)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func (g *GCSStore) List(ctx context.Context, prefix string) ([]string, error) {
	fullPrefix := g.objName(prefix)
	it := g.client.Bucket(g.Bucket).Objects(ctx, &gcs.Query{Prefix: fullPrefix})
	var out []string
	trimBase := ""
	if g.Prefix != "" {
		trimBase = g.Prefix + "/"
	}
	for {
		attrs, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimPrefix(attrs.Name, trimBase))
	}
	sort.Strings(out)
	return out, nil
}

func (g *GCSStore) Location(relPath string) string {
	return fmt.Sprintf("gs://%s/%s", g.Bucket, g.objName(relPath))
}

func (g *GCSStore) Close() error {
	if g.client != nil {
		return g.client.Close()
	}
	return nil
}
