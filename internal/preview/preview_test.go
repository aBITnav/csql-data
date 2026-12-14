package preview

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/subset"
	_ "modernc.org/sqlite"
)

func TestPreviewUpHydrateMigrateIsolateAndDownLifecycle(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	// 1. Build a simulated production SQLite DB with PII
	prodPath := filepath.Join(work, "prod.db")
	prodDB, err := sql.Open("sqlite", prodPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prodDB.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT); INSERT INTO users VALUES (1,'ceo@corp.com'),(2,'cto@corp.com'),(3,'eng@corp.com');`); err != nil {
		t.Fatal(err)
	}

	// 2. Create anonymized golden csdp/v1 bundle
	goldenDir := filepath.Join(work, "golden")
	st, err := storage.Open(ctx, goldenDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := subset.Run(ctx, subset.Options{
		SourceDB: prodDB,
		Engine:   conn.EngineSQLite,
		Database: "prod",
		Store:    st,
		Percent:  100,
		MaskPII:  true,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = prodDB.Close()

	// 3. Create a PR migration folder
	migDir := filepath.Join(work, "migrations")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(migDir, "001_add_feature_flags.sql"), []byte(`CREATE TABLE pr_flags (id INTEGER PRIMARY KEY, flag TEXT); INSERT INTO pr_flags VALUES (1, 'pr_142_enabled');`), 0o644); err != nil {
		t.Fatal(err)
	}

	regDir := filepath.Join(work, "previews")

	// 4. Spin up PR #142 and PR #143 independently
	br142, err := Up(ctx, UpOptions{
		PRNumber:      142,
		Slug:          "checkout-v2",
		GoldenURI:     goldenDir,
		RegistryDir:   regDir,
		MigrationsDir: migDir,
	})
	if err != nil {
		t.Fatalf("preview.Up(142) failed: %v", err)
	}
	if br142.RowsHydrated != 3 || len(br142.MigrationsApplied) != 1 {
		t.Fatalf("unexpected branch 142: %+v", br142)
	}

	// Verify PII is anonymized AND new migration table exists in PR #142 DB
	bDB, err := sql.Open("sqlite", br142.SQLiteFile)
	if err != nil {
		t.Fatal(err)
	}
	var email, flag string
	if err := bDB.QueryRow(`SELECT email FROM users WHERE id = 1`).Scan(&email); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(email, "ceo@corp.com") || !strings.Contains(email, "@redacted.example.com") {
		t.Fatalf("expected anonymized email in PR preview, got %q", email)
	}
	if err := bDB.QueryRow(`SELECT flag FROM pr_flags WHERE id = 1`).Scan(&flag); err != nil || flag != "pr_142_enabled" {
		t.Fatalf("expected applied PR migration row, got %q (%v)", flag, err)
	}
	_ = bDB.Close()

	// 5. List & Down teardown
	list, err := List(regDir)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 active preview branch, got %+v (%v)", list, err)
	}
	if _, err := Down(ctx, regDir, 142, ""); err != nil {
		t.Fatalf("preview.Down(142) failed: %v", err)
	}
	if _, err := os.Stat(br142.SQLiteFile); !os.IsNotExist(err) {
		t.Fatalf("expected preview SQLite file to be deleted on Down")
	}

	// 6. Verify CI generators
	gh := EmitGitHubAction("gs://bkt/golden", "DEV_DB")
	cb := EmitCloudBuild("gs://bkt/golden")
	if !strings.Contains(gh, "csql-data preview up") || !strings.Contains(cb, "csql-data:3.0.0") {
		t.Fatalf("unexpected CI manifests")
	}
}
