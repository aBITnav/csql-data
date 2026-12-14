package transfer

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/datagen"
)

func TestFileBatchWriterAndStreamingImportRoundTrip(t *testing.T) {
	tbl := catalog.Table{
		Schema: "public", Name: "orders",
		Columns: []catalog.Column{
			{Name: "id", DataType: "bigint", AutoIncrement: true},
			{Name: "email", DataType: "varchar", Length: 120},
			{Name: "amount", DataType: "numeric"},
		},
		PrimaryKey: []string{"id"},
	}
	plan, err := datagen.BuildSeedPlan([]catalog.Table{tbl}, datagen.PlanOptions{TargetRows: 120})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		fmt      Format
		compress bool
		ext      string
	}{
		{FormatCSV, false, "orders.csv"},
		{FormatCSV, true, "orders.csv.gz"},
		{FormatJSONL, true, "orders.jsonl.gz"},
		{FormatSQL, false, "orders.sql"},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			dir := t.TempDir()
			fw, err := NewFileBatchWriter(dir, tc.fmt, tc.compress)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := datagen.RunSeed(context.Background(), datagen.SeedRunOptions{
				Tables:      []catalog.Table{tbl},
				Plan:        plan,
				Writer:      fw,
				Concurrency: 2,
				BatchSize:   40,
			})
			if err != nil {
				t.Fatalf("RunSeed failed: %v", err)
			}
			if err := fw.Close(); err != nil {
				t.Fatalf("fw.Close failed: %v", err)
			}
			if rep.RowsInserted != 120 {
				t.Fatalf("expected 120 seeded rows, got %d", rep.RowsInserted)
			}

			if tc.fmt != FormatSQL {
				var readRows int64
				n, err := ReadRowsFromFile(filepath.Join(dir, tc.ext), tc.fmt, 25, func(cols []string, rows [][]any) error {
					if len(cols) != 3 {
						t.Fatalf("expected 3 columns, got %v", cols)
					}
					readRows += int64(len(rows))
					return nil
				})
				if err != nil || n != 120 || readRows != 120 {
					t.Fatalf("ReadRowsFromFile(%s) got n=%d read=%d err=%v", tc.ext, n, readRows, err)
				}
			}
		})
	}
}

func TestCheckpointPersistenceAndSQLBatchBuilder(t *testing.T) {
	ckptPath := filepath.Join(t.TempDir(), "ckpt.json")
	cp, err := LoadOrInitCheckpoint(ckptPath, "migrate", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Update("users", 5000, true, "deadbeef"); err != nil {
		t.Fatal(err)
	}

	reloaded, err := LoadOrInitCheckpoint(ckptPath, "migrate", true)
	if err != nil || !reloaded.IsCompleted("users") || reloaded.IsCompleted("orders") {
		t.Fatalf("checkpoint resume mismatch: err=%v tables=%+v", err, reloaded.Tables)
	}

	// Verify multi-engine SQL batch placeholder generation
	pgSQL := BuildBatchInsertSQL(conn.EnginePostgres, "public", "orders", []string{"id", "status"}, 2)
	if !strings.Contains(pgSQL, "VALUES ($1, $2), ($3, $4)") {
		t.Fatalf("unexpected PG batch SQL: %s", pgSQL)
	}
	mySQL := BuildBatchInsertSQL(conn.EngineMySQL, "shop", "orders", []string{"id", "status"}, 2)
	if !strings.Contains(mySQL, "VALUES (?, ?), (?, ?)") {
		t.Fatalf("unexpected MySQL batch SQL: %s", mySQL)
	}
	msSQL := BuildBatchInsertSQL(conn.EngineSQLServer, "dbo", "Orders", []string{"Id", "Status"}, 2)
	if !strings.Contains(msSQL, "VALUES (@p1, @p2), (@p3, @p4)") {
		t.Fatalf("unexpected SQL Server batch SQL: %s", msSQL)
	}

	// Checksum determinism
	rows := [][]any{{int64(1), "alice@example.com"}, {int64(2), "bob@example.com"}}
	if ComputeRowsChecksum(rows) != ComputeRowsChecksum(rows) {
		t.Fatal("ComputeRowsChecksum is not deterministic")
	}
}
