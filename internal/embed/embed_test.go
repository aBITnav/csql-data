package embed

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestEmbedIncrementalContentHashDeltaSkipsUnchangedRows(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT, embedding TEXT)`); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 6; i++ {
		if _, err := db.Exec(`INSERT INTO docs (id, title, body) VALUES (?, ?, ?)`, i, "Doc", "Body content "+string(rune('0'+i))); err != nil {
			t.Fatal(err)
		}
	}

	opts := Options{
		DB:        db,
		Engine:    conn.EngineSQLite,
		Table:     "docs",
		PKCol:     "id",
		TextCols:  []string{"title", "body"},
		VectorCol: "embedding",
		Provider:  LocalHashProvider{Dims: 16},
		BatchSize: 3,
	}

	// Run 1: embeds all 6 rows in 2 batches
	r1, err := Run(ctx, opts)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if r1.RowsEmbedded != 6 || r1.RowsSkippedUnchanged != 0 || r1.APICalls != 2 || r1.Dims != 16 {
		t.Fatalf("unexpected Run 1 report: %+v", r1)
	}

	// Run 2 (no changes): skips ALL 6 rows with ZERO API calls!
	r2, err := Run(ctx, opts)
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	if r2.RowsEmbedded != 0 || r2.RowsSkippedUnchanged != 6 || r2.APICalls != 0 {
		t.Fatalf("expected 0 embedded & 6 skipped on unchanged Run 2, got %+v", r2)
	}

	// Mutate 1 row and insert 1 new row -> Run 3 embeds ONLY the 2 changed rows!
	if _, err := db.Exec(`UPDATE docs SET body = 'Updated Cloud SQL RAG text' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO docs (id, title, body) VALUES (7, 'New', 'Brand new doc')`); err != nil {
		t.Fatal(err)
	}
	r3, err := Run(ctx, opts)
	if err != nil {
		t.Fatalf("Run 3 failed: %v", err)
	}
	if r3.RowsEmbedded != 2 || r3.RowsSkippedUnchanged != 5 || r3.APICalls != 1 {
		t.Fatalf("expected 2 embedded & 5 skipped on delta Run 3, got %+v", r3)
	}

	var vec string
	if err := db.QueryRow(`SELECT embedding FROM docs WHERE id = 7`).Scan(&vec); err != nil || !strings.HasPrefix(vec, "[") {
		t.Fatalf("expected pgvector-formatted embedding persisted, got %q (%v)", vec, err)
	}
}

func TestGeminiProviderRetries429WithExponentialBackoff(t *testing.T) {
	ctx := context.Background()
	var attempts atomic.Int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
			return
		}
		var req struct {
			Requests []any `json:"requests"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		embs := make([]map[string]any, len(req.Requests))
		for i := range req.Requests {
			embs[i] = map[string]any{"values": []float32{0.5, 0.5, 0.5, 0.5}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"embeddings": embs})
	}))
	defer ts.Close()

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE kb (id INTEGER PRIMARY KEY, txt TEXT, vec TEXT); INSERT INTO kb (id,txt) VALUES (1,'a'),(2,'b');`); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(ctx, Options{
		DB:        db,
		Engine:    conn.EngineSQLite,
		Table:     "kb",
		PKCol:     "id",
		TextCols:  []string{"txt"},
		VectorCol: "vec",
		Provider: GeminiProvider{
			APIKey:     "test-key",
			Endpoint:   ts.URL,
			MaxRetries: 4,
			BaseDelay:  5 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("GeminiProvider embed failed after 429 retries: %v", err)
	}
	if rep.Retries != 2 || rep.RowsEmbedded != 2 || rep.Dims != 4 {
		t.Fatalf("expected 2 retries & 2 embedded rows, got %+v", rep)
	}
}
