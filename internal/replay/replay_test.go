package replay

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/transfer"
)

func TestShadowReplayTranslatesAndBenchmarksLiveSQLite(t *testing.T) {
	ctx := context.Background()
	dbH, err := conn.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "replay.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dbH.Close()

	preset, _ := datagen.PresetSchema("ecommerce", conn.EngineSQLite)
	if _, err := dbH.DB.ExecContext(ctx, datagen.RenderBootstrapDDL(preset, conn.EngineSQLite)); err != nil {
		t.Fatal(err)
	}
	plan, _ := datagen.BuildSeedPlan(preset.Tables, datagen.PlanOptions{TargetRows: 60})
	if _, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
		Tables: preset.Tables, Plan: plan,
		Writer:      &transfer.SQLBatchWriter{DB: dbH.DB, Engine: conn.EngineSQLite},
		Concurrency: 1, BatchSize: 30,
	}); err != nil {
		t.Fatal(err)
	}

	// Captured MySQL-style query log (with IFNULL, LIMIT offset,count, backticks, plus a DELETE skipped by --read-only)
	logText := `
{"sql": "SELECT ` + "`id`" + `, IFNULL(` + "`email`" + `, 'none') FROM ` + "`customers`" + ` LIMIT 0, 5", "durationMs": 4.2}
{"sql": "SELECT COUNT(*) FROM ` + "`orders`" + ` WHERE ` + "`status`" + ` = 'paid'", "durationMs": 6.1}
{"sql": "DELETE FROM ` + "`orders`" + ` WHERE id = 1", "durationMs": 2.0}
`
	queries, err := ParseQueryLog(strings.NewReader(logText))
	if err != nil || len(queries) != 3 {
		t.Fatalf("ParseQueryLog failed: len=%d err=%v", len(queries), err)
	}

	rep, err := Run(ctx, Options{
		SourceEngine: conn.EngineMySQL,
		TargetDB:     dbH.DB,
		TargetEngine: conn.EngineSQLite,
		Queries:      queries,
		Concurrency:  1,
		ReadOnly:     true,
		Translate:    true,
	})
	if err != nil {
		t.Fatalf("replay.Run failed: %v", err)
	}
	if rep.Executed != 2 || rep.Succeeded != 2 || rep.SkippedWrites != 1 || rep.CompatibilityPct != 100 {
		t.Fatalf("unexpected shadow replay report: %+v", rep)
	}
}
