package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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

// ParseS3URI parses `s3://bucket/optional/prefix` into (bucket, prefix, ok).
func ParseS3URI(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "s3://") {
		return "", "", false
	}
	rest := s[5:]
	bucket, prefix, _ := strings.Cut(rest, "/")
	prefix = strings.Trim(prefix, "/")
	return bucket, prefix, bucket != ""
}

// S3Store implements Store over AWS S3, Cloudflare R2, MinIO, or GCS S3-interop using pure-Go AWS SigV4.
type S3Store struct {
	Bucket       string
	Prefix       string
	Region       string
	Endpoint     string // optional override e.g. http://127.0.0.1:9000 or https://<acct>.r2.cloudflarestorage.com
	AccessKey    string
	SecretKey    string
	SessionToken string
	Client       *http.Client
}

// NewS3Store constructs an S3Store reading standard AWS_* env vars when not overridden.
func NewS3Store(bucket, prefix, customEndpoint string) (*S3Store, error) {
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}
	endpoint := strings.TrimSpace(customEndpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("AWS_ENDPOINT_URL"))
	}
	return &S3Store{
		Bucket:       bucket,
		Prefix:       strings.Trim(prefix, "/"),
		Region:       region,
		Endpoint:     strings.TrimRight(endpoint, "/"),
		AccessKey:    os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretKey:    os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken: os.Getenv("AWS_SESSION_TOKEN"),
		Client:       &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

func (s *S3Store) key(rel string) string {
	clean := strings.TrimLeft(path.Clean("/"+rel), "/")
	if s.Prefix == "" {
		return clean
	}
	if clean == "" || clean == "." {
		return s.Prefix
	}
	return s.Prefix + "/" + clean
}

func (s *S3Store) objectURL(key string) string {
	if s.Endpoint != "" {
		return fmt.Sprintf("%s/%s/%s", s.Endpoint, s.Bucket, strings.TrimLeft(key, "/"))
	}
	return fmt.Sprintf("https://%s.s3.%s.amazonaws.com/%s", s.Bucket, s.Region, strings.TrimLeft(key, "/"))
}

func (s *S3Store) bucketURL() string {
	if s.Endpoint != "" {
		return fmt.Sprintf("%s/%s", s.Endpoint, s.Bucket)
	}
	return fmt.Sprintf("https://%s.s3.%s.amazonaws.com", s.Bucket, s.Region)
}

func (s *S3Store) Location(relPath string) string {
	return fmt.Sprintf("s3://%s/%s", s.Bucket, s.key(relPath))
}

func (s *S3Store) OpenWriter(ctx context.Context, relPath string) (io.WriteCloser, error) {
	return &bufferedS3Writer{ctx: ctx, store: s, relPath: relPath}, nil
}

type bufferedS3Writer struct {
	ctx     context.Context
	store   *S3Store
	relPath string
	buf     bytes.Buffer
}

func (w *bufferedS3Writer) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *bufferedS3Writer) Close() error {
	return w.store.WriteBytes(w.ctx, w.relPath, w.buf.Bytes())
}

func (s *S3Store) WriteBytes(ctx context.Context, relPath string, data []byte) error {
	u := s.objectURL(s.key(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	SignAWSV4(req, data, s.Region, "s3", s.AccessKey, s.SecretKey, s.SessionToken, time.Now().UTC())
	resp, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 PUT %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("s3 PUT %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *S3Store) OpenReader(ctx context.Context, relPath string) (io.ReadCloser, error) {
	u := s.objectURL(s.key(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	SignAWSV4(req, nil, s.Region, "s3", s.AccessKey, s.SecretKey, s.SessionToken, time.Now().UTC())
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 GET %s: %w", u, err)
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("s3 GET %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func (s *S3Store) ReadBytes(ctx context.Context, relPath string) ([]byte, error) {
	rc, err := s.OpenReader(ctx, relPath)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func (s *S3Store) List(ctx context.Context, prefix string) ([]string, error) {
	fullPrefix := s.key(prefix)
	q := url.Values{}
	q.Set("list-type", "2")
	if fullPrefix != "" {
		q.Set("prefix", fullPrefix)
	}
	u := s.bucketURL() + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	SignAWSV4(req, nil, s.Region, "s3", s.AccessKey, s.SecretKey, s.SessionToken, time.Now().UTC())
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 LIST %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("s3 LIST %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Contents []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("parsing S3 ListObjectsV2 XML: %w", err)
	}
	var out []string
	for _, c := range parsed.Contents {
		k := c.Key
		if s.Prefix != "" {
			k = strings.TrimPrefix(k, s.Prefix+"/")
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (s *S3Store) Close() error { return nil }

// SignAWSV4 signs an HTTP request with AWS Signature Version 4 (HMAC-SHA256).
// Exported so both S3Store and multi-cloud diagnostics can verify standard AWS SigV4 headers.
func SignAWSV4(req *http.Request, payload []byte, region, service, accessKey, secretKey, sessionToken string, now time.Time) {
	payloadHash := sha256Hex(payload)
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("x-amz-security-token", sessionToken)
	}
	if accessKey == "" || secretKey == "" {
		return
	}

	host := req.URL.Host
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := canonicalQueryString(req.URL.Query())

	headerKeys := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	headerVals := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if sessionToken != "" {
		headerKeys = append(headerKeys, "x-amz-security-token")
		headerVals["x-amz-security-token"] = sessionToken
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		fmt.Fprintf(&canonHeaders, "%s:%s\n", k, headerVals[k])
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", authHeader)
}

func canonicalQueryString(vals url.Values) string {
	if len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), vals[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string) string {
	escaped := url.QueryEscape(s)
	return strings.ReplaceAll(escaped, "+", "%20")
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(data))
	return m.Sum(nil)
}
