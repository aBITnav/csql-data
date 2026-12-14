package drdrill

import (
	"compress/gzip"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
	_ "modernc.org/sqlite"
)

func TestDRDrillPassCertificateAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	// 1. Seed a source DB and pack an immutable csdp/v1 archive
	srcDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer srcDB.Close()
	if _, err := srcDB.Exec(`CREATE TABLE ledger (id INTEGER PRIMARY KEY, acct TEXT, amount REAL); INSERT INTO ledger VALUES (1,'A',100.5),(2,'B',250.0),(3,'C',75.25);`); err != nil {
		t.Fatal(err)
	}

	archiveDir := filepath.Join(work, "archive")
	st, err := storage.Open(ctx, archiveDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portable.Pack(ctx, portable.PackOptions{
		DB:       srcDB,
		Engine:   conn.EngineSQLite,
		Database: "fintech",
		Store:    st,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 2. Execute DR Drill -> must PASS within RTO/RPO SLA and write compliance certificate
	certDir := filepath.Join(work, "certs")
	cert, err := Run(ctx, Options{
		ArchiveURI:   archiveDir,
		RTOSLASec:    60,
		RPOSLAMin:    60,
		SmokeQueries: []string{"SELECT SUM(amount) FROM ledger"},
		OutDir:       certDir,
		Environment:  "prod-fintech-us-central1",
	})
	if err != nil {
		t.Fatalf("drdrill.Run failed: %v", err)
	}
	if cert.Status != "PASS" || !cert.RTOPassed || !cert.RPOPassed || cert.RowsRestored != 3 || cert.CertificateHash == "" {
		t.Fatalf("expected passing DR certificate, got %+v", cert)
	}
	mdBytes, err := os.ReadFile(filepath.Join(certDir, "dr-drill-certificate.md"))
	if err != nil || !strings.Contains(string(mdBytes), "prod-fintech-us-central1") {
		t.Fatalf("expected compliance certificate markdown written: %v", err)
	}

	// 3. Simulate silent bit-rot / shard tampering -> DR Drill MUST detect SHA-256 mismatch and FAIL!
	shardPath := filepath.Join(archiveDir, "shards", "ledger", "part-00000.jsonl.gz")
	f, err := os.Create(shardPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, _ = gz.Write([]byte(`{"id":1,"acct":"TAMPERED","amount":999999}` + "\n"))
	_ = gz.Close()
	_ = f.Close()

	tamperedCert, err := Run(ctx, Options{ArchiveURI: archiveDir, RTOSLASec: 60, RPOSLAMin: 60})
	if err != nil {
		t.Fatalf("tampered drill returned unexpected error: %v", err)
	}
	if tamperedCert.Status != "FAIL" {
		t.Fatalf("expected FAIL verdict on tampered archive, got %+v", tamperedCert)
	}
	if len(tamperedCert.Checks) == 0 || !strings.Contains(tamperedCert.Checks[0].Detail, "TAMPER / BIT-ROT") {
		t.Fatalf("expected TAMPER / BIT-ROT check failure, got %+v", tamperedCert.Checks)
	}
}

func TestDRDrillFailsWhenBackupExceedsRPOSLA(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	srcDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer srcDB.Close()
	_, _ = srcDB.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1,'ok');`)

	archiveDir := filepath.Join(work, "stale_archive")
	st, err := storage.Open(ctx, archiveDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portable.Pack(ctx, portable.PackOptions{DB: srcDB, Engine: conn.EngineSQLite, Database: "db", Store: st}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Backdate manifest CreatedAt to 2020 so RPO SLA (60 min) fails!
	mPath := filepath.Join(archiveDir, "manifest.json")
	raw, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatal(err)
	}
	patched := strings.Replace(string(raw), `"2026-`, `"2020-`, 1)
	if err := os.WriteFile(mPath, []byte(patched), 0o644); err != nil {
		t.Fatal(err)
	}

	cert, err := Run(ctx, Options{ArchiveURI: archiveDir, RTOSLASec: 60, RPOSLAMin: 60})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if cert.Status != "FAIL" || cert.RPOPassed {
		t.Fatalf("expected FAIL due to stale RPO backup, got %+v", cert)
	}
}
