package verify

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
)

func TestDeepRowHashVerifyDetectsDriftAndAutoRepairsLiveSQLite(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "src.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer srcH.Close()

	preset, _ := datagen.PresetSchema("fintech", conn.EngineSQLite)
	if _, err := srcH.DB.ExecContext(ctx, datagen.RenderBootstrapDDL(preset, conn.EngineSQLite)); err != nil {
		t.Fatal(err)
	}
	plan, _ := datagen.BuildSeedPlan(preset.Tables, datagen.PlanOptions{TargetRows: 100})
	if _, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
		Tables: preset.Tables, Plan: plan,
		Writer:      &transfer.SQLBatchWriter{DB: srcH.DB, Engine: conn.EngineSQLite},
		Concurrency: 1, BatchSize: 50,
	}); err != nil {
		t.Fatal(err)
	}

	// Clone via portable pack/unpack into target SQLite DB
	st, _ := storage.NewLocalStore(filepath.Join(tmp, "b"))
	if _, err := portable.Pack(ctx, portable.PackOptions{DB: srcH.DB, Engine: conn.EngineSQLite, Store: st}); err != nil {
		t.Fatal(err)
	}
	tgtH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "tgt.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer tgtH.Close()
	if _, err := portable.Unpack(ctx, portable.UnpackOptions{Store: st, TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite}); err != nil {
		t.Fatal(err)
	}

	// Inject deliberate drift in target: delete 1 child row + mutate 1 parent balance!
	if _, err := tgtH.DB.ExecContext(ctx, "DELETE FROM ledger_entries WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := tgtH.DB.ExecContext(ctx, "UPDATE accounts SET balance = 999999.99 WHERE id = 1"); err != nil {
		t.Fatal(err)
	}

	liveSchema, _ := catalog.Introspect(ctx, srcH.DB, conn.EngineSQLite, "src.db")

	// 1. Detect drift without repair
	driftRep, err := RunDeep(ctx, DeepOptions{
		SourceDB: srcH.DB, SourceEng: conn.EngineSQLite,
		TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite,
		Tables: liveSchema.Tables, ConvertOpts: convert.DefaultOptions(),
		Repair: false,
	})
	if err != nil {
		t.Fatalf("RunDeep failed: %v", err)
	}
	if driftRep.AllMatched {
		t.Fatalf("expected drift detected, got AllMatched=true: %+v", driftRep)
	}

	// 2. Run with Repair=true -> fixes both missing & mutated rows!
	fixRep, err := RunDeep(ctx, DeepOptions{
		SourceDB: srcH.DB, SourceEng: conn.EngineSQLite,
		TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite,
		Tables: liveSchema.Tables, ConvertOpts: convert.DefaultOptions(),
		Repair: true,
	})
	if err != nil {
		t.Fatalf("RunDeep(Repair=true) failed: %v", err)
	}
	if !fixRep.AllMatched || fixRep.TotalRepaired != 2 {
		t.Fatalf("expected 2 repaired rows and AllMatched=true, got %+v", fixRep)
	}

	// 3. Re-verify cleanly -> 100% matched with 0 repairs needed!
	cleanRep, err := RunDeep(ctx, DeepOptions{
		SourceDB: srcH.DB, SourceEng: conn.EngineSQLite,
		TargetDB: tgtH.DB, TargetEng: conn.EngineSQLite,
		Tables: liveSchema.Tables, ConvertOpts: convert.DefaultOptions(),
		Repair: false,
	})
	if err != nil || !cleanRep.AllMatched {
		t.Fatalf("expected clean match after repair, got %+v err=%v", cleanRep, err)
	}
}
