package dossier

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestGenerateUnifiedMigrationDossier(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Seed SQLite DB with PII column
	dbPath := filepath.Join(tmp, "source.db")
	h, err := conn.Open(ctx, "sqlite://"+dbPath, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.DB.Exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, profile TEXT);
		INSERT INTO users VALUES (1, 'alice@company.com', '{"phone":"415-555-0199"}');
	`)
	_ = h.Close()
	if err != nil {
		t.Fatal(err)
	}

	// 2. Sample app directory with a MySQL idiom
	appDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "repo.go"), []byte("package repo\nconst q = `SELECT IFNULL(name, 'anon') FROM users LIMIT 0, 10`\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Sample infra directory with a Terraform Cloud SQL misconfiguration
	infraDir := filepath.Join(tmp, "infra")
	if err := os.MkdirAll(infraDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tf := `resource "google_sql_database_instance" "main" {
  name = "prod-pg"
  settings {
    ip_configuration {
      ipv4_enabled = true
    }
  }
}`
	if err := os.WriteFile(filepath.Join(infraDir, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "dossier-out")
	d, err := Generate(ctx, Options{
		Title:     "Q1 Cloud SQL Readiness Audit",
		SourceURI: "sqlite://" + dbPath,
		AppDir:    appDir,
		InfraDir:  infraDir,
		OutDir:    outDir,
	})
	if err != nil {
		t.Fatalf("dossier.Generate failed: %v", err)
	}
	if len(d.SectionsIncluded) != 6 {
		t.Fatalf("expected all 6 sections, got %v", d.SectionsIncluded)
	}
	if d.Preflight == nil || d.Assessment == nil || d.PII == nil || d.AppScan == nil || d.CloudDoctor == nil || d.Impact == nil {
		t.Fatalf("missing populated section in dossier: %+v", d)
	}
	if d.PII.FindingsCount == 0 {
		t.Fatalf("expected PII findings in dossier")
	}
	if d.AppScan.FindingsCount == 0 {
		t.Fatalf("expected app SQL idiom findings in dossier")
	}

	jsonBytes, err := os.ReadFile(d.JSONPath)
	if err != nil || !strings.Contains(string(jsonBytes), "Q1 Cloud SQL Readiness Audit") {
		t.Fatalf("missing or invalid JSON dossier: err=%v", err)
	}
	htmlBytes, err := os.ReadFile(d.HTMLPath)
	if err != nil {
		t.Fatalf("missing HTML dossier: %v", err)
	}
	html := string(htmlBytes)
	for _, needle := range []string{
		"Q1 Cloud SQL Readiness Audit",
		"1. Database Pre-Flight Readiness",
		"2. Schema Conversion Assessment",
		"3. PII &amp; Compliance Discovery",
		"4. Application Code SQL Dialect Scan",
		"5. Multi-Cloud IaC Security Posture",
		"6. WAL, Bloat, XID Wraparound",
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("HTML dossier missing expected section %q", needle)
		}
	}
}
