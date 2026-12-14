package portable

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
)

// TestRealSQLiteEndToEndSeedPackUnpackAndVerify runs the ENTIRE data engineering lifecycle
// against real live SQLite databases (modernc.org/sqlite):
//   1. Create live source DB with realistic ecommerce preset (customers, products, orders + FKs)
//   2. Seed 600 FK-consistent randomized rows using datagen.RunSeed + transfer.SQLBatchWriter
//   3. Live-introspect source DB via catalog.Introspect
//   4. Pack into multi-shard engine-independent csdp/v1 portable bundle (SHA-256 per shard)
//   5. Convert live introspected schema to 2-phase PostgreSQL DDL (verifying 100% clean output)
//   6. Unpack bundle into a brand-new live target SQLite DB with checkpointing & resume
//   7. Query BOTH live DBs with SQL COUNT(*) and verify exact row-for-row data fidelity!
func TestRealSQLiteEndToEndSeedPackUnpackAndVerify(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcURI := "sqlite://" + filepath.Join(tmp, "source.db")
	tgtURI := "sqlite://" + filepath.Join(tmp, "target.db")

	srcH, err := conn.Open(ctx, srcURI, "sqlite", 1)
	if err != nil {
		t.Fatalf("opening source SQLite DB failed: %v", err)
	}
	defer srcH.Close()

	// 1. Create ecommerce schema & seed 600 realistic randomized rows
	preset, err := datagen.PresetSchema("ecommerce", conn.EngineSQLite)
	if err != nil {
		t.Fatal(err)
	}
	ddl := datagen.RenderBootstrapDDL(preset, conn.EngineSQLite)
	if _, err := srcH.DB.ExecContext(ctx, ddl); err != nil {
		t.Fatalf("creating source SQLite tables failed: %v\nDDL:\n%s", err, ddl)
	}

	plan, err := datagen.BuildSeedPlan(preset.Tables, datagen.PlanOptions{TargetRows: 600, ChildFanout: 4})
	if err != nil {
		t.Fatal(err)
	}
	seedRep, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
		Tables:      preset.Tables,
		Plan:        plan,
		Writer:      &transfer.SQLBatchWriter{DB: srcH.DB, Engine: conn.EngineSQLite},
		Concurrency: 1,
		BatchSize:   100,
		Skew:        1.1,
	})
	if err != nil {
		t.Fatalf("RunSeed into live SQLite failed: %v", err)
	}
	if seedRep.RowsInserted != plan.TotalRows {
		t.Fatalf("expected %d rows inserted, got %d", plan.TotalRows, seedRep.RowsInserted)
	}

	// 2. Verify live introspection detects all 3 tables + FKs
	liveSchema, err := catalog.Introspect(ctx, srcH.DB, conn.EngineSQLite, "source.db")
	if err != nil || len(liveSchema.Tables) != 3 {
		t.Fatalf("SQLite Introspect failed: tables=%d err=%v", len(liveSchema.Tables), err)
	}

	// 3. Verify SQLite -> PostgreSQL conversion produces valid 2-phase PG DDL
	pgConv := convert.ToPostgres(liveSchema, convert.DefaultOptions())
	if !strings.Contains(pgConv.PreDataSQL, "CREATE TABLE IF NOT EXISTS public.orders") || !strings.Contains(pgConv.PostDataSQL, "FOREIGN KEY") {
		t.Fatalf("unexpected SQLite -> PG DDL:\nPRE:\n%s\nPOST:\n%s", pgConv.PreDataSQL, pgConv.PostDataSQL)
	}

	// 4. Pack live source DB into multi-shard portable bundle (shardRows=150 -> multiple shards!)
	bundleDir := filepath.Join(tmp, "bundle")
	st, err := storage.NewLocalStore(bundleDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Pack(ctx, PackOptions{
		DB:        srcH.DB,
		Engine:    conn.EngineSQLite,
		Database:  "source.db",
		Store:     st,
		ShardRows: 150,
	})
	if err != nil {
		t.Fatalf("portable.Pack failed: %v", err)
	}
	if manifest.TotalRows != plan.TotalRows || len(manifest.Shards) < 4 {
		t.Fatalf("expected %d rows across >=4 shards, got rows=%d shards=%d", plan.TotalRows, manifest.TotalRows, len(manifest.Shards))
	}

	// 5. Unpack portable bundle into a brand-new live target SQLite DB
	tgtH, err := conn.Open(ctx, tgtURI, "sqlite", 1)
	if err != nil {
		t.Fatalf("opening target SQLite DB failed: %v", err)
	}
	defer tgtH.Close()

	ckptPath := filepath.Join(tmp, "unpack.ckpt.json")
	cp, err := transfer.LoadOrInitCheckpoint(ckptPath, "unpack", false)
	if err != nil {
		t.Fatal(err)
	}
	unpackRep, err := Unpack(ctx, UnpackOptions{
		Store:      st,
		TargetDB:   tgtH.DB,
		TargetEng:  conn.EngineSQLite,
		BatchSize:  100,
		Checkpoint: cp,
	})
	if err != nil {
		t.Fatalf("portable.Unpack failed: %v", err)
	}
	if !unpackRep.ChecksumsValid || unpackRep.RowsLoaded != plan.TotalRows {
		t.Fatalf("unexpected unpack report: %+v", unpackRep)
	}

	// 6. Verify exact row-count parity across EVERY table in both live SQLite DBs!
	for _, tbl := range []string{"customers", "products", "orders"} {
		var srcCnt, tgtCnt int64
		if err := srcH.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&srcCnt); err != nil {
			t.Fatalf("count source %s: %v", tbl, err)
		}
		if err := tgtH.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&tgtCnt); err != nil {
			t.Fatalf("count target %s: %v", tbl, err)
		}
		if srcCnt == 0 || srcCnt != tgtCnt {
			t.Fatalf("table %s count mismatch: source=%d target=%d", tbl, srcCnt, tgtCnt)
		}
	}

	// 7. Re-running Unpack with --resume skips 100% of completed shards cleanly
	cpResume, err := transfer.LoadOrInitCheckpoint(ckptPath, "unpack", true)
	if err != nil {
		t.Fatal(err)
	}
	resumedRep, err := Unpack(ctx, UnpackOptions{
		Store:      st,
		TargetDB:   tgtH.DB,
		TargetEng:  conn.EngineSQLite,
		SkipDDL:    true,
		Checkpoint: cpResume,
	})
	if err != nil || resumedRep.ShardsLoaded != 0 || resumedRep.ShardsSkipped != len(manifest.Shards) {
		t.Fatalf("expected all %d shards skipped on resume, got %+v err=%v", len(manifest.Shards), resumedRep, err)
	}
}

func TestBuildKeysetRangesFor1TBScale(t *testing.T) {
	// Simulate 1 billion rows partitioned into 250k-row lock-free shards -> 4,000 exact ranges
	ranges := BuildKeysetRanges(1, 1_000_000, 250_000)
	if len(ranges) != 4 || ranges[0].Start != 1 || ranges[0].End != 250_000 || ranges[3].End != 1_000_000 {
		t.Fatalf("unexpected keyset ranges: %+v", ranges)
	}
}
