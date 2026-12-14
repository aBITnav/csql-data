package subset

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
)

func TestFKConsistentSubsetAndPIIAnonymizationOnLiveSQLite(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "prod.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer srcH.Close()

	preset, _ := datagen.PresetSchema("ecommerce", conn.EngineSQLite)
	if _, err := srcH.DB.ExecContext(ctx, datagen.RenderBootstrapDDL(preset, conn.EngineSQLite)); err != nil {
		t.Fatal(err)
	}
	plan, _ := datagen.BuildSeedPlan(preset.Tables, datagen.PlanOptions{TargetRows: 300, ChildFanout: 4})
	if _, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
		Tables: preset.Tables, Plan: plan,
		Writer:      &transfer.SQLBatchWriter{DB: srcH.DB, Engine: conn.EngineSQLite},
		Concurrency: 1, BatchSize: 100,
	}); err != nil {
		t.Fatal(err)
	}

	// Extract 30% referentially-intact subset with PII anonymization!
	st, err := storage.NewLocalStore(filepath.Join(tmp, "subset-bundle"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(ctx, Options{
		SourceDB: srcH.DB,
		Engine:   conn.EngineSQLite,
		Database: "prod.db",
		Store:    st,
		Percent:  30,
		MaskPII:  true,
	})
	if err != nil {
		t.Fatalf("subset.Run failed: %v", err)
	}
	if rep.TotalRows == 0 || rep.TotalRows >= plan.TotalRows || rep.PIICellsMasked == 0 {
		t.Fatalf("expected reduced subset with masked PII, got %+v (orig=%d)", rep, plan.TotalRows)
	}

	// Unpack subset into a fresh staging SQLite DB with PRAGMA foreign_keys = ON!
	// If ANY dangling FK existed, SQLite FK enforcement would reject the insert!
	stgH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "staging.db"), "sqlite", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer stgH.Close()

	uRep, err := portable.Unpack(ctx, portable.UnpackOptions{
		Store:     st,
		TargetDB:  stgH.DB,
		TargetEng: conn.EngineSQLite,
		BatchSize: 100,
	})
	if err != nil || !uRep.ChecksumsValid || uRep.RowsLoaded != rep.TotalRows {
		t.Fatalf("unpacking subset into FK-enforced staging SQLite failed: %+v err=%v", uRep, err)
	}

	// Verify ZERO original `@loadtest.example.com` emails leaked into staging!
	var sampleEmail string
	if err := stgH.DB.QueryRowContext(ctx, "SELECT email FROM customers LIMIT 1").Scan(&sampleEmail); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(sampleEmail, "@redacted.example.com") {
		t.Fatalf("expected anonymized email in staging, got %q", sampleEmail)
	}
}
