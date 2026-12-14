package cutover

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	_ "modernc.org/sqlite"
)

func TestCutoverEndToEndLiveSQLiteDrainVerifyAndArtifacts(t *testing.T) {
	ctx := context.Background()
	src, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	tgt, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer tgt.Close()

	ddl := `CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total REAL, updated_at TEXT)`
	for _, db := range []*sql.DB{src, tgt} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}

	// Source has 3 rows; target initially has only row 1 (simulating lag before final cutover)
	if _, err := src.Exec(`INSERT INTO orders VALUES (1,'alice',10.5,'2026-01-01T00:00:00Z'),(2,'bob',22.0,'2026-01-02T00:00:00Z'),(3,'carol',99.5,'2026-01-03T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tgt.Exec(`INSERT INTO orders VALUES (1,'alice',10.5,'2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	rep, err := Run(ctx, Options{
		SourceDB:     src,
		SourceEngine: conn.EngineSQLite,
		SourceName:   "src",
		TargetDB:     tgt,
		TargetEngine: conn.EngineSQLite,
		TargetName:   "tgt",
		WatermarkCol: "updated_at",
		StateFile:    filepath.Join(outDir, "cdc.state.json"),
		OutDir:       outDir,
		VerifyDeep:   true,
	})
	if err != nil {
		t.Fatalf("cutover.Run failed: %v", err)
	}
	if !rep.ReadyForTraffic || !rep.VerifyMatched {
		t.Fatalf("expected ReadyForTraffic=true & VerifyMatched=true, got %+v", rep)
	}
	if rep.FinalDeltaRows != 3 {
		t.Fatalf("expected 3 drained delta rows on initial watermark run, got %d", rep.FinalDeltaRows)
	}
	if !strings.Contains(rep.SequenceSyncSQL, "setval(pg_get_serial_sequence('public.orders', 'id')") {
		t.Fatalf("expected sequence sync SQL for orders.id, got:\n%s", rep.SequenceSyncSQL)
	}
	if _, err := os.Stat(filepath.Join(outDir, "03_rollback_plan.json")); err != nil {
		t.Fatalf("expected rollback plan artifact written: %v", err)
	}
}
