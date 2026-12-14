package lakehouse

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/parquetio"
	"github.com/aBITnav/csql-data/internal/storage"
	_ "modernc.org/sqlite"
)

func TestLakehouseExportPartitionedParquetIcebergMetadataAndBigLakeDDL(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE TABLE events (id INTEGER PRIMARY KEY, region TEXT NOT NULL, amount REAL, payload TEXT)`); err != nil {
		t.Fatal(err)
	}
	rows := [][4]any{
		{1, "us-central1", 19.5, "checkout"},
		{2, "us-central1", 42.0, "renewal"},
		{3, "europe-west4", 99.0, "upgrade"},
		{4, "asia-south1", 12.25, "signup"},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO events VALUES (?, ?, ?, ?)`, r[0], r[1], r[2], r[3]); err != nil {
			t.Fatal(err)
		}
	}

	outDir := t.TempDir()
	st, err := storage.Open(ctx, outDir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rep, err := Export(ctx, Options{
		SourceDB:     db,
		Engine:       conn.EngineSQLite,
		Database:     "analytics",
		Store:        st,
		PartitionCol: "region",
		BQProject:    "gcp-prod-123",
		BQDataset:    "lakehouse_prod",
	})
	if err != nil {
		t.Fatalf("lakehouse.Export failed: %v", err)
	}
	if rep.TablesExported != 1 || rep.TotalRows != 4 || rep.TotalFiles != 3 {
		t.Fatalf("expected 1 table, 4 rows, 3 Hive partitions, got %+v", rep)
	}

	// Verify Iceberg v2 metadata JSON structure
	metaBytes, err := os.ReadFile(filepath.Join(outDir, "events", "metadata", "v1.metadata.json"))
	if err != nil {
		t.Fatalf("missing Iceberg v1.metadata.json: %v", err)
	}
	var meta IcebergMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("invalid Iceberg metadata JSON: %v", err)
	}
	if meta.FormatVersion != 2 || len(meta.Snapshots) != 1 || meta.Snapshots[0].Summary["added-records"] != "4" {
		t.Fatalf("unexpected Iceberg metadata: %+v", meta)
	}

	// Verify actual Parquet partition file is readable with exact rows!
	pqPath := filepath.Join(outDir, "events", "data", "region=us-central1", "part-00000.parquet")
	f, err := os.Open(pqPath)
	if err != nil {
		t.Fatalf("expected partitioned Parquet file %s: %v", pqPath, err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	cols, readRows, err := parquetio.ReadAll(f, fi.Size())
	if err != nil {
		t.Fatalf("parquetio.ReadAll failed: %v", err)
	}
	if len(cols) != 4 || len(readRows) != 2 {
		t.Fatalf("expected 4 cols & 2 us-central1 rows, got %d cols / %d rows", len(cols), len(readRows))
	}

	// Verify BigQuery BigLake DDL
	if !strings.Contains(rep.BigLakeDDL, "CREATE OR REPLACE EXTERNAL TABLE `gcp-prod-123.lakehouse_prod.events`") || !strings.Contains(rep.BigLakeDDL, "format = 'PARQUET'") {
		t.Fatalf("unexpected BigLake DDL:\n%s", rep.BigLakeDDL)
	}
}
