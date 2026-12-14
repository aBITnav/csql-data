package cli

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := NewRootCmd(strings.NewReader(""), &stdout, &stderr)
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), err
}

func TestV3CLIAllNewCommandsEndToEnd(t *testing.T) {
	work := t.TempDir()
	dbPath := filepath.Join(work, "app.db")
	dbURI := "sqlite://" + dbPath

	// 1. Seed a live SQLite DB via `dummy`
	if _, err := runCLI(t, "dummy", "--preset", "ecommerce", "--rows", "12", "--target", dbURI, "--create-tables", "--agent"); err != nil {
		t.Fatalf("dummy failed: %v", err)
	}

	// 2. `sandbox snapshot`, mutate, `sandbox diff`, `sandbox restore`, `sandbox list`
	snapDir := filepath.Join(work, "snaps")
	out, err := runCLI(t, "sandbox", "snapshot", "--source", dbURI, "--name", "base", "--store-dir", snapDir, "--agent")
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("sandbox snapshot failed: err=%v out=%s", err, out)
	}

	// Mutate DB via `fuzz`
	out, err = runCLI(t, "fuzz", "--target", dbURI, "--rows", "5", "--seed", "99", "--agent")
	if err != nil || !strings.Contains(out, `"rowsInserted"`) {
		t.Fatalf("fuzz failed: err=%v out=%s", err, out)
	}

	// Diff should show mutations
	out, err = runCLI(t, "sandbox", "diff", "--source", dbURI, "--name", "base", "--store-dir", snapDir, "--json")
	if err != nil || !strings.Contains(out, `"identical": false`) {
		t.Fatalf("sandbox diff expected non-identical: err=%v out=%s", err, out)
	}

	// Restore back to exact baseline
	out, err = runCLI(t, "sandbox", "restore", "--source", dbURI, "--name", "base", "--store-dir", snapDir, "--json")
	if err != nil || !strings.Contains(out, `"restoredRows"`) {
		t.Fatalf("sandbox restore failed: err=%v out=%s", err, out)
	}

	// 3. `eval-migration` reversible round-trip check
	upFile := filepath.Join(work, "up.sql")
	downFile := filepath.Join(work, "down.sql")
	_ = os.WriteFile(upFile, []byte(`CREATE TABLE promo_codes (id INTEGER PRIMARY KEY, code TEXT); INSERT INTO promo_codes VALUES (1,'LAUNCH');`), 0o644)
	_ = os.WriteFile(downFile, []byte(`DROP TABLE IF EXISTS promo_codes;`), 0o644)
	out, err = runCLI(t, "eval-migration", "--source", dbURI, "--up", upFile, "--down", downFile, "--json")
	if err != nil || !strings.Contains(out, `"passed": true`) || !strings.Contains(out, `"reversible": true`) {
		t.Fatalf("eval-migration failed: err=%v out=%s", err, out)
	}

	// 4. `subset --mask-pii` -> `preview up` -> `preview list` -> `preview down` -> `preview emit-ci`
	goldenDir := filepath.Join(work, "golden")
	if _, err := runCLI(t, "subset", "--source", dbURI, "--percent", "100", "--mask-pii", "--out", goldenDir); err != nil {
		t.Fatalf("subset failed: %v", err)
	}
	regDir := filepath.Join(work, "previews")
	out, err = runCLI(t, "preview", "up", "--pr", "77", "--slug", "v3-check", "--golden", goldenDir, "--registry-dir", regDir, "--json")
	if err != nil || !strings.Contains(out, `"pr_77_v3_check"`) {
		t.Fatalf("preview up failed: err=%v out=%s", err, out)
	}
	out, err = runCLI(t, "preview", "list", "--registry-dir", regDir, "--json")
	if err != nil || !strings.Contains(out, `"prNumber": 77`) {
		t.Fatalf("preview list failed: err=%v out=%s", err, out)
	}
	if _, err := runCLI(t, "preview", "down", "--pr", "77", "--registry-dir", regDir); err != nil {
		t.Fatalf("preview down failed: %v", err)
	}
	out, err = runCLI(t, "preview", "emit-ci", "--provider", "github")
	if err != nil || !strings.Contains(out, "csql-data preview up") {
		t.Fatalf("preview emit-ci failed: err=%v", err)
	}

	// 5. `lakehouse` export -> Parquet + Iceberg v2 metadata + BigLake DDL
	whDir := filepath.Join(work, "warehouse")
	out, err = runCLI(t, "lakehouse", "--source", dbURI, "--out", whDir, "--bq-project", "demo-proj", "--json")
	if err != nil || !strings.Contains(out, `"tablesExported": 3`) {
		t.Fatalf("lakehouse failed: err=%v out=%s", err, out)
	}

	// 6. `gcp-scaffold` -> `gcp-doctor` (closed-loop 100/100 score!)
	infraDir := filepath.Join(work, "gcp-infra")
	if _, err := runCLI(t, "gcp-scaffold", "--project", "acme-cloud", "--instance", "orders-pg", "--out-dir", infraDir); err != nil {
		t.Fatalf("gcp-scaffold failed: %v", err)
	}
	out, err = runCLI(t, "gcp-doctor", "--dir", infraDir, "--json")
	if err != nil || !strings.Contains(out, `"postureScore": 100`) {
		t.Fatalf("gcp-doctor expected 100/100 on scaffold, got err=%v out=%s", err, out)
	}

	// 7. `dr-drill` against golden archive -> PASS + Compliance Certificate
	certDir := filepath.Join(work, "certs")
	out, err = runCLI(t, "dr-drill", "--archive", goldenDir, "--out-dir", certDir, "--rto-sla-sec", "60", "--json")
	if err != nil || !strings.Contains(out, `"status": "PASS"`) {
		t.Fatalf("dr-drill failed: err=%v out=%s", err, out)
	}

	// 8. `embed` incremental delta test on SQLite
	embDBPath := filepath.Join(work, "rag.db")
	edb, err := sql.Open("sqlite", embDBPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = edb.Exec(`CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT, body TEXT, embedding TEXT); INSERT INTO articles (id,title,body) VALUES (1,'GCP','Cloud SQL'),(2,'AI','pgvector');`)
	_ = edb.Close()

	out1, err := runCLI(t, "embed", "--source", "sqlite://"+embDBPath, "--table", "articles", "--text-cols", "title,body", "--vector-col", "embedding", "--dims", "8", "--json")
	if err != nil {
		t.Fatalf("embed run 1 failed: %v (%s)", err, out1)
	}
	var eRep1 map[string]any
	_ = json.Unmarshal([]byte(out1), &eRep1)
	if eRep1["rowsEmbedded"] != float64(2) {
		t.Fatalf("expected 2 embedded on run 1, got %v", eRep1)
	}
	out2, err := runCLI(t, "embed", "--source", "sqlite://"+embDBPath, "--table", "articles", "--text-cols", "title,body", "--vector-col", "embedding", "--dims", "8", "--json")
	if err != nil {
		t.Fatalf("embed run 2 failed: %v (%s)", err, out2)
	}
	var eRep2 map[string]any
	_ = json.Unmarshal([]byte(out2), &eRep2)
	if eRep2["rowsSkippedUnchanged"] != float64(2) || eRep2["apiCalls"] != float64(0) {
		t.Fatalf("expected 2 skipped & 0 API calls on unchanged run 2, got %v", eRep2)
	}
}
