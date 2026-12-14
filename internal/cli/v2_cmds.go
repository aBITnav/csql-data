package cli

import (
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/external"
	"github.com/aBITnav/csql-data/internal/portable"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
	"github.com/spf13/cobra"
)

func newDummyCmd(app *App) *cobra.Command {
	var (
		preset      string
		customCols  string
		tableName   string
		targetURI   string
		toDir       string
		engineRaw   string
		formatStr   string
		compress    bool
		sizeStr     string
		rowsFlag    int64
		tpsFlag     float64
		rateStr     string
		concurrency int
		batchSize   int
		skew        float64
		padBytes    int
		seedVal     uint64
		createTbls  bool
	)

	cmd := &cobra.Command{
		Use:   "dummy",
		Short: "Generate randomized realistic dummy schemas & data instantly (presets: ecommerce, fintech, saas, iot or --columns)",
		Example: `  # Create & populate a realistic ecommerce database inside SQLite or Cloud SQL Postgres:
  csql-data dummy --preset ecommerce --rows 5000 --target sqlite://demo.db --create-tables
  csql-data dummy --preset fintech --size 5GB --tps 25000 --target "cloudsql://app@proj:us-central1:load-pg/app?iam=true" --create-tables

  # Generate custom randomized dummy data into local files or GCS (gs://bucket/prefix):
  csql-data dummy --table events --columns id:bigint,email:varchar,amount:numeric,payload:json --rows 10000 --to ./dummy-out --format jsonl --compress`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			targetBytes, err := datagen.ParseByteSize(sizeStr)
			if err != nil {
				return err
			}
			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}

			eng := conn.EnginePostgres
			if strings.TrimSpace(targetURI) != "" {
				parsed, pErr := conn.ParseTarget(targetURI, engineRaw)
				if pErr != nil {
					return pErr
				}
				eng = parsed.Engine
			} else if engineRaw != "" {
				eng, err = conn.ParseEngine(engineRaw)
				if err != nil {
					return err
				}
			}

			var ds catalog.DatabaseSchema
			if strings.TrimSpace(customCols) != "" {
				tbl, cErr := datagen.ParseCustomTableSpec(tableName, customCols, eng)
				if cErr != nil {
					return cErr
				}
				ds = catalog.DatabaseSchema{Engine: eng, Tables: []catalog.Table{tbl}}
			} else {
				ds, err = datagen.PresetSchema(preset, eng)
				if err != nil {
					return err
				}
			}

			plan, err := datagen.BuildSeedPlan(ds.Tables, datagen.PlanOptions{
				TargetBytes: targetBytes,
				TargetRows:  rowsFlag,
				MinRowBytes: int64(padBytes),
			})
			if err != nil {
				return err
			}

			var (
				writer  datagen.BatchWriter
				closeFn func() error
			)
			if strings.TrimSpace(targetURI) != "" {
				h, oErr := conn.Open(ctx, targetURI, string(eng), concurrency+2)
				if oErr != nil {
					return oErr
				}
				defer h.Close()
				if createTbls {
					ddl := datagen.RenderBootstrapDDL(ds, eng)
					if _, eErr := h.DB.ExecContext(ctx, ddl); eErr != nil {
						return fmt.Errorf("creating dummy tables: %w", eErr)
					}
				}
				if eng == conn.EngineSQLite {
					concurrency = 1 // avoid SQLite busy lock across concurrent writers
				}
				writer = &transfer.SQLBatchWriter{DB: h.DB, Engine: eng}
			} else {
				if strings.TrimSpace(toDir) == "" {
					toDir = "./dummy-data"
				}
				fmtKind, fErr := transfer.ParseFormat(formatStr)
				if fErr != nil {
					return fErr
				}
				if storage.IsRemoteURI(toDir) {
					// Stream cleanly to GCS / S3 / Azure Blob store
					st, sErr := storage.Open(ctx, toDir, "")
					if sErr != nil {
						return sErr
					}
					defer st.Close()
					sw, sErr := transfer.NewStoreBatchWriter(ctx, st, fmtKind, compress)
					if sErr != nil {
						return sErr
					}
					writer = sw
					closeFn = sw.Close
				} else {
					fw, fErr := transfer.NewFileBatchWriter(toDir, fmtKind, compress)
					if fErr != nil {
						return fErr
					}
					writer = fw
					closeFn = fw.Close
				}
			}

			rep, err := datagen.RunSeed(ctx, datagen.SeedRunOptions{
				Tables:      ds.Tables,
				Plan:        plan,
				Writer:      writer,
				Concurrency: concurrency,
				BatchSize:   batchSize,
				TargetTPS:   tpsFlag,
				TargetRate:  rateBytes,
				Seed:        seedVal,
				Skew:        skew,
				PadBytes:    padBytes,
			})
			if closeFn != nil {
				if cErr := closeFn(); cErr != nil && err == nil {
					err = cErr
				}
			}
			if err != nil {
				return err
			}

			if app.JSONOutput {
				return app.EmitJSON("dummy", map[string]any{"preset": preset, "plan": plan, "report": rep})
			}
			fmt.Fprintf(app.Stdout, "Dummy data generated: %d rows (%s) across %d table(s) in %.2fs (%.1f rows/s)\n",
				rep.RowsInserted, rep.BytesHuman, len(ds.Tables), rep.DurationSec, rep.AchievedTPS)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&preset, "preset", "ecommerce", "Built-in multi-table preset: ecommerce, fintech, saas, iot")
	f.StringVar(&customCols, "columns", "", "Custom shorthand columns e.g. id:bigint,email:varchar,amount:numeric,payload:json")
	f.StringVar(&tableName, "table", "dummy_records", "Table name when using --columns")
	f.StringVar(&targetURI, "target", "", "Optional live target DB URI (postgres://, mysql://, sqlserver://, sqlite://, cloudsql://)")
	f.StringVar(&toDir, "to", "", "Optional output path or GCS URI (./dir or gs://bucket/prefix) when not writing to a DB")
	f.StringVar(&engineRaw, "engine", "postgres", "Target engine when creating tables")
	f.StringVar(&formatStr, "format", "csv", "File format when using --to: csv, jsonl, sql")
	f.BoolVar(&compress, "compress", true, "Gzip-compress file output")
	f.StringVar(&sizeStr, "size", "", "Target dataset size (e.g. 500MB, 10GB)")
	f.Int64Var(&rowsFlag, "rows", 1000, "Total row count across tables (when --size is not set)")
	f.Float64Var(&tpsFlag, "tps", 0, "Throttle rows/sec")
	f.StringVar(&rateStr, "rate", "", "Throttle bytes/sec (e.g. 50MB/s)")
	f.IntVar(&concurrency, "concurrency", 4, "Concurrent generator workers")
	f.IntVar(&batchSize, "batch-size", 500, "Rows per batch")
	f.Float64Var(&skew, "skew", 0, "Hot-key FK skew factor (e.g. 1.2)")
	f.IntVar(&padBytes, "row-bytes", 0, "Minimum bytes per row")
	f.Uint64Var(&seedVal, "seed", 42, "Deterministic PRNG seed")
	f.BoolVar(&createTbls, "create-tables", true, "Automatically CREATE TABLEs on --target before inserting dummy rows")
	return cmd
}

func newPackCmd(app *App) *cobra.Command {
	var (
		sourceURI   string
		engineRaw   string
		outURI      string
		shardRows   int64
		concurrency int
		maxTPS      float64
		rateStr     string
		gcsEndpoint string
	)
	cmd := &cobra.Command{
		Use:   "pack",
		Short: "Export ANY engine (MySQL, SQL Server, Postgres, SQLite) to an engine-independent sharded bundle (local or gs:// GCS)",
		Example: `  # Pack a 1TB MySQL database into parallel keyset-sharded GCS portable bundles:
  csql-data pack --source "mysql://user:pw@host:3306/prod" --out gs://my-mig-bucket/prod-bundle --shard-rows 250000 --concurrency 16 --rate 100MB/s`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}
			h, err := conn.Open(ctx, sourceURI, engineRaw, concurrency+2)
			if err != nil {
				return err
			}
			defer h.Close()

			st, err := storage.Open(ctx, outURI, gcsEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()

			manifest, err := portable.Pack(ctx, portable.PackOptions{
				DB:          h.DB,
				Engine:      h.Target.Engine,
				Database:    h.Target.Database,
				Store:       st,
				ShardRows:   shardRows,
				Concurrency: concurrency,
				MaxTPS:      maxTPS,
				MaxRate:     rateBytes,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("pack", manifest)
			}
			fmt.Fprintf(app.Stdout, "Packed %s (%d tables, %d rows, %d shards) -> %s\n",
				manifest.SourceEngine, manifest.TotalTables, manifest.TotalRows, len(manifest.Shards), st.Location("manifest.json"))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source DB URI (mysql://, sqlserver://, postgres://, sqlite://, cloudsql://)")
	f.StringVar(&engineRaw, "engine", "", "Optional source engine hint")
	f.StringVarP(&outURI, "out", "o", "", "Destination directory or GCS URI (e.g. ./bundle or gs://bucket/prefix)")
	f.Int64Var(&shardRows, "shard-rows", 100_000, "Max rows per compressed shard (tune to ~250k-500k for 1TB migrations)")
	f.IntVar(&concurrency, "concurrency", 8, "Parallel keyset-range shard workers")
	f.Float64Var(&maxTPS, "max-tps", 0, "Throttle reads to max rows/sec")
	f.StringVar(&rateStr, "rate", "", "Throttle reads to max byte rate (e.g. 50MB/s)")
	f.StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint (for offline emulator testing)")
	f.StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}

func newUnpackCmd(app *App) *cobra.Command {
	var (
		fromURI      string
		targetURI    string
		engineRaw    string
		targetSchema string
		batchSize    int
		maxTPS       float64
		rateStr      string
		skipDDL      bool
		checkpoint   string
		resume       bool
		gcsEndpoint  string
	)
	cmd := &cobra.Command{
		Use:   "unpack",
		Short: "Load an engine-independent portable bundle (from local disk or gs:// GCS) into PostgreSQL or any engine with SHA-256 verification",
		Example: `  # Port a packed MySQL/SQL Server GCS bundle seamlessly into Cloud SQL PostgreSQL:
  csql-data unpack --from gs://my-mig-bucket/prod-bundle --target "cloudsql://postgres:pw@proj:us-central1:prod-pg/app?engine=postgres" --resume`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}
			st, err := storage.Open(ctx, fromURI, gcsEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()

			h, err := conn.Open(ctx, targetURI, engineRaw, 16)
			if err != nil {
				return err
			}
			defer h.Close()

			cp, err := transfer.LoadOrInitCheckpoint(checkpoint, "unpack", resume)
			if err != nil {
				return err
			}
			cOpts := convert.DefaultOptions()
			cOpts.TargetSchema = targetSchema

			rep, err := portable.Unpack(ctx, portable.UnpackOptions{
				Store:       st,
				TargetDB:    h.DB,
				TargetEng:   h.Target.Engine,
				ConvertOpts: cOpts,
				BatchSize:   batchSize,
				MaxTPS:      maxTPS,
				MaxRate:     rateBytes,
				SkipDDL:     skipDDL,
				Checkpoint:  cp,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("unpack", rep)
			}
			fmt.Fprintf(app.Stdout, "Unpacked %s -> %s: %d shards (%d skipped), %d rows in %.2fs (sha256Verified=%v)\n",
				rep.SourceEngine, rep.TargetEngine, rep.ShardsLoaded, rep.ShardsSkipped, rep.RowsLoaded, rep.DurationSec, rep.ChecksumsValid)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&fromURI, "from", "", "Source portable bundle path or GCS URI (./bundle or gs://bucket/prefix)")
	f.StringVar(&targetURI, "target", "", "Target DB URI (postgres://, cloudsql://, mysql://, sqlserver://, sqlite://)")
	f.StringVar(&engineRaw, "engine", "", "Optional target engine hint")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.IntVar(&batchSize, "batch-size", 2000, "Rows per transactional batch insert")
	f.Float64Var(&maxTPS, "max-tps", 0, "Throttle target writes to max rows/sec")
	f.StringVar(&rateStr, "rate", "", "Throttle target writes to max byte rate")
	f.BoolVar(&skipDDL, "skip-ddl", false, "Skip automatic DDL creation")
	f.StringVar(&checkpoint, "checkpoint", ".csql-data-unpack.ckpt.json", "Per-shard checkpoint file for 1TB+ --resume")
	f.BoolVar(&resume, "resume", false, "Skip shards already completed in --checkpoint")
	f.StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint")
	f.StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	_ = cmd.MarkFlagRequired("from")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newToolsCmd(app *App) *cobra.Command {
	var (
		emitPGLoader bool
		sourceURI    string
		targetURI    string
		workers      int
	)
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Inspect complementary migration tools (pgloader, mydumper, pg_dump, gcloud) & generate tuned pgloader configs",
		RunE: func(_ *cobra.Command, _ []string) error {
			if emitPGLoader {
				if sourceURI == "" || targetURI == "" {
					return fmt.Errorf("--source and --target are required with --emit-pgloader")
				}
				fmt.Fprint(app.Stdout, external.RenderPGLoaderScript(sourceURI, targetURI, workers, 10000))
				return nil
			}
			tools := external.DetectInstalledTools()
			if app.JSONOutput {
				return app.EmitJSON("tools", tools)
			}
			fmt.Fprintln(app.Stdout, "Complementary Database Migration Ecosystem Tools:")
			for _, t := range tools {
				status := "NOT INSTALLED"
				if t.Installed {
					status = "INSTALLED (" + t.Path + ")"
				}
				fmt.Fprintf(app.Stdout, "  • %-10s [%s]\n    Role: %s\n    Enhancement: %s\n", t.Name, status, t.Role, t.HowEnhanced)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&emitPGLoader, "emit-pgloader", false, "Emit a tuned high-throughput pgloader .load script for MySQL/SQL Server -> PG")
	f.StringVar(&sourceURI, "source", "", "Source URI for --emit-pgloader")
	f.StringVar(&targetURI, "target", "", "Target PG URI for --emit-pgloader")
	f.IntVar(&workers, "workers", 8, "Worker threads for --emit-pgloader")
	return cmd
}
