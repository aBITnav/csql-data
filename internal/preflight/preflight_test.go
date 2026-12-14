package preflight

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/storage"
	_ "modernc.org/sqlite"
)

func TestPreflightDetectsBlockersAndGeneratesFixItSQL(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Create a table with NO primary key, plus embedded NUL bytes, zero dates, and oversized blob
	stmts := []string{
		`CREATE TABLE heap_events (event_type TEXT, payload TEXT, created_at TEXT)`,
		`CREATE TABLE clean_users (id INTEGER PRIMARY KEY, email TEXT)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := db.Exec(`INSERT INTO heap_events VALUES (?, ?, ?)`, "login", "bad\x00nul-byte", "0000-00-00 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO heap_events VALUES (?, ?, ?)`, "upload", strings.Repeat("A", 2048), "2026-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO clean_users VALUES (1, 'alice@example.com')`); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{
		DB:          db,
		Engine:      conn.EngineSQLite,
		Database:    "testdb",
		SampleRows:  100,
		MaxRowBytes: 1024, // low threshold to trigger oversized warning
	})
	if err != nil {
		t.Fatalf("preflight.Run failed: %v", err)
	}

	if rep.TablesChecked != 2 {
		t.Fatalf("expected 2 tables checked, got %d", rep.TablesChecked)
	}
	if rep.Blockers < 3 {
		t.Fatalf("expected >=3 blockers (MISSING_PRIMARY_KEY, EMBEDDED_NUL_BYTE, MYSQL_ZERO_DATE_DATA), got %d: %+v", rep.Blockers, rep.Issues)
	}
	if rep.Warnings < 1 {
		t.Fatalf("expected >=1 warning (OVERSIZED_ROW_OR_BLOB), got %d", rep.Warnings)
	}
	if rep.ReadinessScore >= 100 {
		t.Fatalf("expected reduced readiness score, got %d", rep.ReadinessScore)
	}
	if !strings.Contains(rep.FixItSQL, "ADD COLUMN _csql_id") {
		t.Fatalf("expected FixItSQL to contain surrogate PK fix, got:\n%s", rep.FixItSQL)
	}
}

func TestSanitizeValueStripsNULFixesUTF8NullsZeroDateAndOffloadsBlob(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	opts := SanitizeOptions{
		StripNULBytes:  true,
		FixInvalidUTF8: true,
		FixZeroDates:   true,
		MaxBlobBytes:   64,
		OffloadStore:   store,
		OffloadPrefix:  "blobs",
	}
	var stats SanitizeStats

	// 1. NUL byte stripping
	v1, err := SanitizeValue(ctx, "users", "bio", "hello\x00world", opts, &stats)
	if err != nil || v1 != "helloworld" {
		t.Fatalf("expected helloworld, got %v (%v)", v1, err)
	}

	// 2. Invalid UTF-8 repair
	v2, err := SanitizeValue(ctx, "users", "bio", string([]byte{'o', 'k', 0xff, 0xfe}), opts, &stats)
	if err != nil || !strings.HasPrefix(v2.(string), "ok") {
		t.Fatalf("unexpected utf8 fix result: %v (%v)", v2, err)
	}

	// 3. MySQL zero date -> nil
	v3, err := SanitizeValue(ctx, "users", "created_at", "0000-00-00 00:00:00", opts, &stats)
	if err != nil || v3 != nil {
		t.Fatalf("expected nil for zero date, got %v (%v)", v3, err)
	}

	// 4. Oversized blob offloaded to store
	big := []byte(strings.Repeat("Z", 256))
	v4, err := SanitizeValue(ctx, "docs", "body", big, opts, &stats)
	if err != nil {
		t.Fatalf("blob offload failed: %v", err)
	}
	uri, ok := v4.(string)
	if !ok || !strings.Contains(uri, "blobs/docs/body/") {
		t.Fatalf("expected offloaded blob location URI, got %v", v4)
	}

	if stats.NULBytesStripped != 1 || stats.InvalidUTF8Fixed != 1 || stats.ZeroDatesNulled != 1 || stats.BlobsOffloaded != 1 {
		t.Fatalf("unexpected sanitize stats: %+v", stats)
	}
}
