package embed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
)

// Provider abstracts batch text -> embedding vector calls (Gemini API, Vertex AI, or zero-cost local deterministic hash).
type Provider interface {
	Name() string
	EmbedBatch(ctx context.Context, texts []string) (vectors [][]float32, retries int, err error)
}

// LocalHashProvider generates deterministic L2-normalized vectors locally for zero-cost offline CI testing.
type LocalHashProvider struct {
	Dims int
}

func (p LocalHashProvider) Name() string { return "local-hash" }

func (p LocalHashProvider) EmbedBatch(_ context.Context, texts []string) ([][]float32, int, error) {
	dims := p.Dims
	if dims <= 0 {
		dims = 64
	}
	out := make([][]float32, len(texts))
	for i, txt := range texts {
		vec := make([]float32, dims)
		var norm float64
		for d := 0; d < dims; d++ {
			h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s", d, txt)))
			bits := binary.BigEndian.Uint32(h[:4])
			val := (float64(bits)/float64(math.MaxUint32))*2.0 - 1.0
			vec[d] = float32(val)
			norm += val * val
		}
		inv := float32(1.0 / math.Sqrt(norm))
		for d := range vec {
			vec[d] *= inv
		}
		out[i] = vec
	}
	return out, 0, nil
}

// GeminiProvider calls Google's Gemini API `:batchEmbedContents` with automatic 429/503 exponential backoff.
type GeminiProvider struct {
	APIKey     string
	Model      string        // e.g. "models/text-embedding-004" or "models/gemini-embedding-001"
	Endpoint   string        // optional override for httptest / custom proxy
	MaxRetries int           // default 4
	BaseDelay  time.Duration // default 200ms
	Client     *http.Client
}

func (p GeminiProvider) Name() string { return "gemini:" + p.modelName() }

func (p GeminiProvider) modelName() string {
	if p.Model == "" {
		return "models/text-embedding-004"
	}
	if !strings.HasPrefix(p.Model, "models/") {
		return "models/" + p.Model
	}
	return p.Model
}

func (p GeminiProvider) EmbedBatch(ctx context.Context, texts []string) ([][]float32, int, error) {
	model := p.modelName()
	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/%s:batchEmbedContents?key=%s", model, p.APIKey)
	}
	maxRetries := p.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 4
	}
	baseDelay := p.BaseDelay
	if baseDelay <= 0 {
		baseDelay = 200 * time.Millisecond
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	reqs := make([]map[string]any, len(texts))
	for i, t := range texts {
		reqs[i] = map[string]any{
			"model": model,
			"content": map[string]any{
				"parts": []map[string]any{{"text": t}},
			},
		}
	}
	payload, _ := json.Marshal(map[string]any{"requests": reqs})

	var retries int
	for attempt := 0; attempt <= maxRetries; attempt++ {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, retries, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(httpReq)
		if err != nil {
			if attempt == maxRetries {
				return nil, retries, err
			}
			retries++
			select {
			case <-ctx.Done():
				return nil, retries, ctx.Err()
			case <-time.After(baseDelay * time.Duration(1<<attempt)):
			}
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if attempt == maxRetries {
				return nil, retries, fmt.Errorf("embedding API HTTP %d after %d retries: %s", resp.StatusCode, retries, string(body))
			}
			retries++
			select {
			case <-ctx.Done():
				return nil, retries, ctx.Err()
			case <-time.After(baseDelay * time.Duration(1<<attempt)):
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, retries, fmt.Errorf("embedding API HTTP %d: %s", resp.StatusCode, string(body))
		}

		var parsed struct {
			Embeddings []struct {
				Values []float32 `json:"values"`
			} `json:"embeddings"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, retries, fmt.Errorf("decoding Gemini embeddings response: %w", err)
		}
		if len(parsed.Embeddings) != len(texts) {
			return nil, retries, fmt.Errorf("expected %d embeddings, got %d", len(texts), len(parsed.Embeddings))
		}
		vecs := make([][]float32, len(parsed.Embeddings))
		for i, e := range parsed.Embeddings {
			vecs[i] = e.Values
		}
		return vecs, retries, nil
	}
	return nil, retries, fmt.Errorf("embedding retries exhausted")
}

// Options configures content-hashed incremental embedding sync from text columns -> vector column.
type Options struct {
	DB        *sql.DB
	Engine    conn.Engine
	Table     string
	PKCol     string
	TextCols  []string
	VectorCol string
	Provider  Provider
	BatchSize int
	RatePerSec float64 // optional batch rate limit
}

// Report summarizes incremental embedding execution, skipped unchanged rows, retries, and cost savings.
type Report struct {
	Provider             string  `json:"provider"`
	Table                string  `json:"table"`
	RowsScanned          int64   `json:"rowsScanned"`
	RowsEmbedded         int64   `json:"rowsEmbedded"`
	RowsSkippedUnchanged int64   `json:"rowsSkippedUnchanged"`
	APICalls             int     `json:"apiCalls"`
	Retries              int     `json:"retries"`
	Dims                 int     `json:"dims"`
	EstCostUSD           float64 `json:"estCostUsd"`
	DurationSec          float64 `json:"durationSeconds"`
}

// Run performs incremental SHA-256 content-hashed embedding synchronization:
// creates `_csql_embed_state` tracking (table, pk, sha256_hash), skips unchanged rows completely,
// embeds only new or mutated rows in rate-limited batches, and persists pgvector-compatible `[v1,v2,...]` literals.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Table == "" || len(opts.TextCols) == 0 || opts.VectorCol == "" {
		return Report{}, fmt.Errorf("embed requires Table, TextCols, and VectorCol")
	}
	if opts.PKCol == "" {
		opts.PKCol = "id"
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 50
	}
	if opts.Provider == nil {
		opts.Provider = LocalHashProvider{Dims: 64}
	}

	start := time.Now()
	rep := Report{Provider: opts.Provider.Name(), Table: opts.Table}

	// Ensure sidecar content-hash state table exists
	_, err := opts.DB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS _csql_embed_state (
			tbl TEXT NOT NULL,
			pk_val TEXT NOT NULL,
			content_hash TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tbl, pk_val)
		)`)
	if err != nil {
		return rep, fmt.Errorf("creating _csql_embed_state table: %w", err)
	}

	// Load existing content hashes for this table
	existingHashes := make(map[string]string)
	hRows, err := opts.DB.QueryContext(ctx, fmt.Sprintf("SELECT pk_val, content_hash FROM _csql_embed_state WHERE tbl = %s", ph(opts.Engine, 1)), opts.Table)
	if err == nil {
		for hRows.Next() {
			var pk, ch string
			if hRows.Scan(&pk, &ch) == nil {
				existingHashes[pk] = ch
			}
		}
		_ = hRows.Close()
	}

	// Scan source table rows
	selCols := make([]string, 0, 1+len(opts.TextCols))
	selCols = append(selCols, quoteEmb(opts.Engine, opts.PKCol))
	for _, c := range opts.TextCols {
		selCols = append(selCols, quoteEmb(opts.Engine, c))
	}
	rows, err := opts.DB.QueryContext(ctx, fmt.Sprintf("SELECT %s FROM %s", strings.Join(selCols, ", "), quoteEmb(opts.Engine, opts.Table)))
	if err != nil {
		return rep, fmt.Errorf("reading source table %s: %w", opts.Table, err)
	}

	type pendingRow struct {
		pkRaw any
		pkStr string
		text  string
		hash  string
	}
	var toEmbed []pendingRow
	var totalChars int64

	vals := make([]any, 1+len(opts.TextCols))
	ptrs := make([]any, 1+len(opts.TextCols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			return rep, err
		}
		rep.RowsScanned++
		pkRaw := vals[0]
		pkStr := stringifyEmb(pkRaw)

		var parts []string
		for i := 1; i < len(vals); i++ {
			if vals[i] != nil {
				parts = append(parts, stringifyEmb(vals[i]))
			}
		}
		combined := strings.Join(parts, "\n")
		sum := sha256.Sum256([]byte(combined))
		hashHex := hex.EncodeToString(sum[:16])

		if existingHashes[pkStr] == hashHex {
			rep.RowsSkippedUnchanged++
			continue
		}
		totalChars += int64(len(combined))
		toEmbed = append(toEmbed, pendingRow{pkRaw: pkRaw, pkStr: pkStr, text: combined, hash: hashHex})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}

	// Embed & upsert only changed rows in batches
	var rateDelay time.Duration
	if opts.RatePerSec > 0 {
		rateDelay = time.Duration(float64(time.Second) / opts.RatePerSec)
	}

	updateSQL := fmt.Sprintf("UPDATE %s SET %s = %s WHERE %s = %s",
		quoteEmb(opts.Engine, opts.Table), quoteEmb(opts.Engine, opts.VectorCol), ph(opts.Engine, 1),
		quoteEmb(opts.Engine, opts.PKCol), ph(opts.Engine, 2))
	stateUpsertSQL := fmt.Sprintf(
		"INSERT INTO _csql_embed_state (tbl, pk_val, content_hash, updated_at) VALUES (%s, %s, %s, %s) ON CONFLICT (tbl, pk_val) DO UPDATE SET content_hash = excluded.content_hash, updated_at = excluded.updated_at",
		ph(opts.Engine, 1), ph(opts.Engine, 2), ph(opts.Engine, 3), ph(opts.Engine, 4))

	nowStr := time.Now().UTC().Format(time.RFC3339)

	for i := 0; i < len(toEmbed); i += opts.BatchSize {
		end := i + opts.BatchSize
		if end > len(toEmbed) {
			end = len(toEmbed)
		}
		batch := toEmbed[i:end]
		texts := make([]string, len(batch))
		for j, r := range batch {
			texts[j] = r.text
		}
		if rateDelay > 0 && i > 0 {
			time.Sleep(rateDelay)
		}

		vecs, retries, err := opts.Provider.EmbedBatch(ctx, texts)
		rep.APICalls++
		rep.Retries += retries
		if err != nil {
			return rep, fmt.Errorf("embedding batch %d..%d: %w", i, end, err)
		}

		for j, r := range batch {
			if len(vecs[j]) > 0 && rep.Dims == 0 {
				rep.Dims = len(vecs[j])
			}
			vecLiteral := formatVectorLiteral(vecs[j])
			if _, err := opts.DB.ExecContext(ctx, updateSQL, vecLiteral, r.pkRaw); err != nil {
				return rep, fmt.Errorf("updating vector for %s=%s: %w", opts.PKCol, r.pkStr, err)
			}
			if _, err := opts.DB.ExecContext(ctx, stateUpsertSQL, opts.Table, r.pkStr, r.hash, nowStr); err != nil {
				return rep, fmt.Errorf("recording embed content hash: %w", err)
			}
			rep.RowsEmbedded++
		}
	}

	// Approx Gemini text-embedding cost (~$0.000025 per 1k chars)
	if !strings.HasPrefix(rep.Provider, "local") {
		rep.EstCostUSD = math.Round((float64(totalChars)/1000.0)*0.000025*1_000_000) / 1_000_000
	}
	rep.DurationSec = math.Round(time.Since(start).Seconds()*1000) / 1000
	return rep, nil
}

func formatVectorLiteral(v []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'f', 6, 32))
	}
	b.WriteByte(']')
	return b.String()
}

func stringifyEmb(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}

func ph(engine conn.Engine, idx int) string {
	switch engine {
	case conn.EnginePostgres:
		return fmt.Sprintf("$%d", idx)
	case conn.EngineSQLServer:
		return fmt.Sprintf("@p%d", idx)
	default:
		return "?"
	}
}

func quoteEmb(engine conn.Engine, id string) string {
	switch engine {
	case conn.EngineMySQL:
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	case conn.EngineSQLServer:
		return "[" + strings.ReplaceAll(id, "]", "]]") + "]"
	default:
		return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
	}
}
