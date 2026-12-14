package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndConvertAssessAndSeed(t *testing.T) {
	run := func(args ...string) (string, string, error) {
		var out, errBuf bytes.Buffer
		root := NewRootCmd(strings.NewReader(""), &out, &errBuf)
		root.SetArgs(args)
		err := root.ExecuteContext(context.Background())
		return out.String(), errBuf.String(), err
	}

	tmp := t.TempDir()

	// 1. Offline MySQL -> PostgreSQL convert + artifacts
	mysqlFile := filepath.Join(tmp, "mysql_schema.sql")
	_ = os.WriteFile(mysqlFile, []byte(`
CREATE TABLE `+"`users`"+` (
  `+"`id`"+` int unsigned NOT NULL AUTO_INCREMENT,
  `+"`email`"+` varchar(255) NOT NULL,
  `+"`active`"+` tinyint(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (`+"`id`"+`)
) ENGINE=InnoDB;
CREATE TABLE `+"`orders`"+` (
  `+"`id`"+` bigint unsigned NOT NULL AUTO_INCREMENT,
  `+"`user_id`"+` int unsigned NOT NULL,
  `+"`total`"+` decimal(12,2) NOT NULL,
  PRIMARY KEY (`+"`id`"+`),
  CONSTRAINT `+"`fk_orders_user`"+` FOREIGN KEY (`+"`user_id`"+`) REFERENCES `+"`users`"+` (`+"`id`"+`)
) ENGINE=InnoDB;
`), 0o644)

	pgOutDir := filepath.Join(tmp, "pg_mysql_out")
	out, _, err := run("convert", "--source-engine", "mysql", "--from-file", mysqlFile, "--out-dir", pgOutDir, "--agent")
	if err != nil || !strings.Contains(out, `"ok":true`) || !strings.Contains(out, "01_pre_data.sql") {
		t.Fatalf("convert(mysql) failed: out=%q err=%v", out, err)
	}

	// 2. Offline SQL Server -> PostgreSQL assess
	mssqlFile := filepath.Join(tmp, "mssql_schema.sql")
	_ = os.WriteFile(mssqlFile, []byte(`
CREATE TABLE [dbo].[Invoices] (
    [InvoiceId] [int] IDENTITY(1,1) NOT NULL,
    [ExternalId] [uniqueidentifier] NOT NULL DEFAULT (NEWID()),
    [Amount] [money] NOT NULL DEFAULT ((0)),
    [Notes] [nvarchar](max) NULL,
    CONSTRAINT [PK_Invoices] PRIMARY KEY CLUSTERED ([InvoiceId])
) ON [PRIMARY]
GO
`), 0o644)

	out, _, err = run("assess", "--source-engine", "sqlserver", "--from-file", mssqlFile)
	if err != nil || !strings.Contains(out, "Readiness Score:") || !strings.Contains(out, "NUMERIC(19,4)") {
		t.Fatalf("assess(sqlserver) failed: out=%q err=%v", out, err)
	}

	// 3. Seed --dry-run target size planning (100MB)
	out, _, err = run("seed", "--schema-file", mysqlFile, "--engine", "mysql", "--size", "100MB", "--dry-run", "--agent")
	if err != nil || !strings.Contains(out, `"dryRun":true`) || !strings.Contains(out, `"totalRows":`) {
		t.Fatalf("seed --dry-run failed: out=%q err=%v", out, err)
	}

	// 4. Offline synthetic dataset generation (CSV + gzip)
	dataDir := filepath.Join(tmp, "dataset")
	out, _, err = run("seed", "--schema-file", mysqlFile, "--engine", "mysql", "--rows", "200", "--to-dir", dataDir, "--format", "csv", "--compress", "--agent")
	if err != nil || !strings.Contains(out, `"rowsInserted":200`) {
		t.Fatalf("seed --to-dir failed: out=%q err=%v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "orders.csv.gz")); err != nil {
		t.Fatalf("expected orders.csv.gz generated: %v", err)
	}

	// 5. Real live SQLite E2E via CLI: dummy -> pack -> unpack -> export -> tools
	srcDB := "sqlite://" + filepath.Join(tmp, "cli_src.db")
	tgtDB := "sqlite://" + filepath.Join(tmp, "cli_tgt.db")
	bundleDir := filepath.Join(tmp, "cli_bundle")

	out, _, err = run("dummy", "--preset", "fintech", "--rows", "150", "--target", srcDB, "--create-tables", "--agent")
	if err != nil || !strings.Contains(out, `"rowsInserted":150`) {
		t.Fatalf("csql-data dummy into live SQLite failed: out=%q err=%v", out, err)
	}
	out, _, err = run("pack", "--source", srcDB, "--out", bundleDir, "--shard-rows", "50", "--agent")
	if err != nil || !strings.Contains(out, `"totalRows":150`) {
		t.Fatalf("csql-data pack from live SQLite failed: out=%q err=%v", out, err)
	}
	out, _, err = run("unpack", "--from", bundleDir, "--target", tgtDB, "--checkpoint", filepath.Join(tmp, "u.ckpt"), "--agent")
	if err != nil || !strings.Contains(out, `"rowsLoaded":150`) || !strings.Contains(out, `"checksumsValid":true`) {
		t.Fatalf("csql-data unpack into live SQLite failed: out=%q err=%v", out, err)
	}
	out, _, err = run("tools", "--emit-pgloader", "--source", "mysql://u:p@h/db", "--target", "postgresql://u:p@h/db")
	if err != nil || !strings.Contains(out, "LOAD DATABASE") {
		t.Fatalf("csql-data tools --emit-pgloader failed: out=%q err=%v", out, err)
	}

	// 6. v1.0.0 CLI E2E: subset (--mask-pii), export (--format parquet), verify --deep, replay, sync, AlloyDB/Spanner dialects
	subsetDir := filepath.Join(tmp, "cli_subset")
	out, _, err = run("subset", "--source", srcDB, "--percent", "40", "--mask-pii", "--out", subsetDir, "--agent")
	if err != nil || !strings.Contains(out, `"maskPii":true`) {
		t.Fatalf("csql-data subset failed: out=%q err=%v", out, err)
	}
	pqDir := filepath.Join(tmp, "cli_parquet")
	out, _, err = run("export", "--source", srcDB, "--out-dir", pqDir, "--format", "parquet", "--checkpoint", filepath.Join(tmp, "pq.ckpt"), "--agent")
	if err != nil || !strings.Contains(out, `"totalRows":150`) {
		t.Fatalf("csql-data export --format parquet failed: out=%q err=%v", out, err)
	}
	if _, err := os.Stat(filepath.Join(pqDir, "accounts.parquet")); err != nil {
		t.Fatalf("expected accounts.parquet generated: %v", err)
	}
	out, _, err = run("verify", "--source", srcDB, "--target", tgtDB, "--deep", "--agent")
	if err != nil || !strings.Contains(out, `"allMatched":true`) {
		t.Fatalf("csql-data verify --deep failed: out=%q err=%v", out, err)
	}
	qlog := filepath.Join(tmp, "queries.sql")
	_ = os.WriteFile(qlog, []byte("SELECT COUNT(*) FROM accounts;\nSELECT * FROM ledger_entries LIMIT 5;\n"), 0o644)
	out, _, err = run("replay", "--log-file", qlog, "--source-engine", "mysql", "--target", tgtDB, "--agent")
	if err != nil || !strings.Contains(out, `"compatibilityPercent":100`) {
		t.Fatalf("csql-data replay failed: out=%q err=%v", out, err)
	}
	out, _, err = run("sync", "--source", srcDB, "--target", tgtDB, "--watermark-col", "id", "--state-file", filepath.Join(tmp, "cdc.json"), "--agent")
	if err != nil || !strings.Contains(out, `"eventsApplied":150`) {
		t.Fatalf("csql-data sync failed: out=%q err=%v", out, err)
	}
	out, _, err = run("convert", "--source-engine", "sqlserver", "--from-file", mssqlFile, "--target-dialect", "spanner-pg", "--agent")
	if err != nil || !strings.Contains(out, "bit_reversed_positive") {
		t.Fatalf("csql-data convert --target-dialect spanner-pg failed: out=%q err=%v", out, err)
	}
}
