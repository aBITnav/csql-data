package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestWebUIConsoleAndLiveSandboxWorkflow(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbFile := filepath.Join(tmp, "ui.db")
	dbURI := "sqlite://" + dbFile
	storeDir := filepath.Join(tmp, "snaps")
	infraDir := filepath.Join(tmp, "infra")
	_ = os.MkdirAll(infraDir, 0o755)
	_ = os.WriteFile(filepath.Join(infraDir, "main.tf"), []byte(`resource "google_sql_database_instance" "db" { name = "x" }`), 0o644)

	h, err := conn.Open(ctx, dbURI, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.DB.Exec(`
		CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT, balance INTEGER);
		INSERT INTO accounts VALUES (1, 'founder@startup.io', 1000);
	`)
	_ = h.Close()
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(NewServer(Options{
		DefaultSourceURI: dbURI,
		DefaultStoreDir:  storeDir,
		DefaultInfraDir:  infraDir,
	}).Handler())
	defer srv.Close()

	// 1. Embedded HTML console
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(html), "Control Console") {
		t.Fatalf("unexpected / response: status=%d", resp.StatusCode)
	}

	// 2. Health, Impact, Doctor, Preflight, PII, Schema
	post := func(path string, body any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		r, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(r.Body)
			t.Fatalf("POST %s returned %d: %s", path, r.StatusCode, string(b))
		}
		var out map[string]any
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}

	imp := post("/api/impact", map[string]any{"Rows": 10000000, "AvgRowBytes": 512, "IndexCount": 3, "DurationMinutes": 30})
	if imp["totalDiskFootprintGb"].(float64) <= 0 {
		t.Fatalf("unexpected impact response: %+v", imp)
	}

	doc := post("/api/doctor", map[string]any{})
	if doc["filesAudited"].(float64) < 1 {
		t.Fatalf("unexpected doctor response: %+v", doc)
	}

	pf := post("/api/preflight", map[string]any{})
	if pf["tablesChecked"].(float64) != 1 {
		t.Fatalf("unexpected preflight response: %+v", pf)
	}

	piiRep := post("/api/pii", map[string]any{})
	if piiRep["findingsCount"].(float64) < 1 {
		t.Fatalf("expected PII findings: %+v", piiRep)
	}

	schemaRep := post("/api/schema", map[string]any{})
	if len(schemaRep["tables"].([]any)) != 1 {
		t.Fatalf("unexpected schema response: %+v", schemaRep)
	}

	// 3. Full live Sandbox Snapshot -> Mutate -> Diff -> Restore -> Diff over HTTP!
	post("/api/sandbox/snapshot", map[string]any{"name": "base"})

	h2, err := conn.Open(ctx, dbURI, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = h2.DB.Exec(`UPDATE accounts SET balance = 0 WHERE id = 1;`)
	_ = h2.Close()

	diff1 := post("/api/sandbox/diff", map[string]any{"name": "base"})
	if diff1["identical"].(bool) {
		t.Fatalf("expected diff identical=false after mutation, got %+v", diff1)
	}

	post("/api/sandbox/restore", map[string]any{"name": "base"})

	diff2 := post("/api/sandbox/diff", map[string]any{"name": "base"})
	if !diff2["identical"].(bool) {
		t.Fatalf("expected diff identical=true after HTTP 1-click rollback, got %+v", diff2)
	}
}
