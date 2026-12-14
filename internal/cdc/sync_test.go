package cdc

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

func TestIncrementalCDCDeltaSyncLiveSQLite(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "src.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer srcH.Close()
	tgtH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "tgt.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer tgtH.Close()

	ddl := `CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, updated_at TEXT NOT NULL);`
	if _, err := srcH.DB.ExecContext(ctx, ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := tgtH.DB.ExecContext(ctx, ddl); err != nil {
		t.Fatal(err)
	}

	// Initial 2 rows in source
	_, _ = srcH.DB.ExecContext(ctx, `INSERT INTO orders VALUES (1, 'pending', '2026-12-14T10:00:00Z'), (2, 'paid', '2026-12-14T10:01:00Z')`)

	stateFile := filepath.Join(tmp, "cdc_state.json")
	rep1, err := Run(ctx, SyncOptions{
		SourceDB: srcH.DB, SourceEng: conn.EngineSQLite, SourceName: "src.db",
		TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite,
		ConvertOpts: convert.DefaultOptions(), WatermarkCol: "updated_at", StateFile: stateFile,
	})
	if err != nil || rep1.EventsApplied != 2 {
		t.Fatalf("CDC sync #1 failed: %+v err=%v", rep1, err)
	}

	// Simulate live production traffic: UPDATE row 1 + INSERT row 3 with newer watermarks
	_, _ = srcH.DB.ExecContext(ctx, `UPDATE orders SET status = 'shipped', updated_at = '2026-12-14T10:05:00Z' WHERE id = 1`)
	_, _ = srcH.DB.ExecContext(ctx, `INSERT INTO orders VALUES (3, 'pending', '2026-12-14T10:06:00Z')`)

	// Sync #2 picks up ONLY the 2 changed rows via durable cursor!
	rep2, err := Run(ctx, SyncOptions{
		SourceDB: srcH.DB, SourceEng: conn.EngineSQLite, SourceName: "src.db",
		TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite,
		ConvertOpts: convert.DefaultOptions(), WatermarkCol: "updated_at", StateFile: stateFile,
	})
	if err != nil || rep2.EventsApplied != 2 {
		t.Fatalf("CDC sync #2 expected 2 delta events, got %+v err=%v", rep2, err)
	}

	var status1 string
	var total int
	_ = tgtH.DB.QueryRowContext(ctx, `SELECT status FROM orders WHERE id = 1`).Scan(&status1)
	_ = tgtH.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders`).Scan(&total)
	if status1 != "shipped" || total != 3 {
		t.Fatalf("expected target row 1=shipped & total=3, got status=%q total=%d", status1, total)
	}
}
