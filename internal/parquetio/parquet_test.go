package parquetio

import (
	"context"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/storage"
)

func TestParquetRoundTripWriteAndRead(t *testing.T) {
	ctx := context.Background()
	st, err := storage.NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	tbl := catalog.Table{
		Schema: "public", Name: "telemetry",
		Columns: []catalog.Column{
			{Name: "id", DataType: "bigint", AutoIncrement: true, Nullable: false},
			{Name: "region", DataType: "varchar", Length: 32, Nullable: false},
			{Name: "temperature", DataType: "double", Nullable: false},
			{Name: "is_online", DataType: "boolean", Nullable: false},
			{Name: "note", DataType: "text", Nullable: true},
		},
		PrimaryKey: []string{"id"},
	}

	plan, err := datagen.BuildSeedPlan([]catalog.Table{tbl}, datagen.PlanOptions{TargetRows: 120})
	if err != nil {
		t.Fatal(err)
	}

	pw := NewParquetBatchWriter(ctx, st)
	rep, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
		Tables:      []catalog.Table{tbl},
		Plan:        plan,
		Writer:      pw,
		Concurrency: 2,
		BatchSize:   40,
	})
	if err != nil {
		t.Fatalf("RunSeed to Parquet failed: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("Parquet Close failed: %v", err)
	}
	if rep.RowsInserted != 120 {
		t.Fatalf("expected 120 parquet rows written, got %d", rep.RowsInserted)
	}

	rc, err := st.OpenReader(ctx, "telemetry.parquet")
	if err != nil {
		t.Fatalf("opening telemetry.parquet failed: %v", err)
	}
	defer rc.Close()

	var readRows int64
	var gotCols []string
	n, err := ReadParquetRows(rc, 35, func(cols []string, rows [][]any) error {
		gotCols = cols
		readRows += int64(len(rows))
		return nil
	})
	if err != nil || n != 120 || readRows != 120 || len(gotCols) != 5 {
		t.Fatalf("ReadParquetRows failed: n=%d read=%d cols=%v err=%v", n, readRows, gotCols, err)
	}
}
