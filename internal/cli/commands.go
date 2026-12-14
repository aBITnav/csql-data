package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
	"github.com/aBITnav/csql-data/internal/parquetio"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/transfer"
	"github.com/aBITnav/csql-data/internal/verify"
	"github.com/spf13/cobra"
)

func loadSourceSchema(ctx context.Context, fromFile, sourceURI, engineRaw string) (catalog.DatabaseSchema, error) {
	if strings.TrimSpace(fromFile) != "" {
		eng, err := conn.ParseEngine(engineRaw)
		if err != nil {
			return catalog.DatabaseSchema{}, fmt.Errorf("--source-engine is required with --from-file: %w", err)
		}
		raw, err := os.ReadFile(fromFile)
		if err != nil {
			return catalog.DatabaseSchema{}, fmt.Errorf("reading %s: %w", fromFile, err)
		}
		return catalog.ParseDDL(string(raw), eng)
	}
	if strings.TrimSpace(sourceURI) == "" {
		return catalog.DatabaseSchema{}, fmt.Errorf("specify either --from-file <schema.sql> or --source <dsn|cloudsql://...>")
	}
	h, err := conn.Open(ctx, sourceURI, engineRaw, 4)
	if err != nil {
		return catalog.DatabaseSchema{}, err
	}
	defer h.Close()
	return catalog.Introspect(ctx, h.DB, h.Target.Engine, h.Target.Database)
}

func newConvertCmd(app *App) *cobra.Command {
	var (
		fromFile       string
		sourceURI      string
		sourceEngine    string
		outDir          string
		targetDialect   string
		targetSchema    string
		preserveCase    bool
		preserveDBO     bool
		tinyInt1Bool    bool
		jsonAsJSONB     bool
		enumNative      bool
		concurrentIdxs  bool
		mssqlUniqNull   bool
		bin16UUID       bool
		ciText          bool
		convertRoutines bool
	)

	cmd := &cobra.Command{
		Use:   "convert",
		Short: "Convert a MySQL or SQL Server schema (dump file or live DB) into 2-phase PostgreSQL DDL + Assessment",
		Example: `  csql-data convert --source-engine mysql --from-file legacy_mysql.sql --out-dir ./pg-migration
  csql-data convert --source-engine sqlserver --from-file erp_mssql.sql --out-dir ./pg-migration --agent
  csql-data convert --source "cloudsql://root:pw@proj:us-central1:my-mysql/shop?engine=mysql" --out-dir ./pg-migration`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ds, err := loadSourceSchema(cmd.Context(), fromFile, sourceURI, sourceEngine)
			if err != nil {
				return err
			}
			dialect, err := convert.ParseTargetDialect(targetDialect)
			if err != nil {
				return err
			}
			opts := convert.Options{
				TargetDialect:           dialect,
				TargetSchema:            targetSchema,
				PreserveSourceCase:      preserveCase,
				PreserveDBOSchema:       preserveDBO,
				TinyInt1AsBool:          tinyInt1Bool,
				JSONAsJSONB:             jsonAsJSONB,
				EnumAsNativeType:        enumNative,
				IndexesConcurrently:     concurrentIdxs,
				FKNotValid:              true,
				PreserveMSSQLUniqueNull: mssqlUniqNull,
				Binary16AsUUID:          bin16UUID,
				CaseInsensitiveText:     ciText,
				ConvertRoutines:         convertRoutines,
			}
			res := convert.ToPostgres(ds, opts)

			var written []string
			if strings.TrimSpace(outDir) != "" {
				written, err = res.WriteArtifacts(outDir)
				if err != nil {
					return err
				}
			}

			if app.JSONOutput {
				return app.EmitJSON("convert", map[string]any{
					"assessment":   res.Assessment,
					"writtenFiles": written,
					"preDataSql":   res.PreDataSQL,
					"postDataSql":  res.PostDataSQL,
					"sequencesSql": res.SequencesSQL,
					"viewsSql":     res.ViewsSQL,
					"routinesSql":  res.RoutinesSQL,
				})
			}

			if len(written) > 0 {
				fmt.Fprintf(app.Stdout, "Converted %s -> PostgreSQL (Readiness Score: %d/100)\n",
					strings.ToUpper(string(ds.Engine)), res.Assessment.ReadinessScore)
				fmt.Fprintf(app.Stdout, "  Tables: %d | Columns: %d | Indexes: %d | FKs: %d | Views: %d\n",
					res.Assessment.TotalTables, res.Assessment.TotalColumns, res.Assessment.TotalIndexes, res.Assessment.TotalForeignKeys, res.Assessment.TotalViews)
				fmt.Fprintf(app.Stdout, "  Auto: %d | Caveats: %d | Manual Review: %d\n\n",
					res.Assessment.AutoConverted, res.Assessment.WithCaveats, res.Assessment.ManualReview)
				for _, p := range written {
					fmt.Fprintf(app.Stdout, "  [OK] Wrote %s\n", p)
				}
				return nil
			}

			fmt.Fprint(app.Stdout, res.PreDataSQL)
			fmt.Fprint(app.Stdout, res.PostDataSQL)
			fmt.Fprint(app.Stdout, res.SequencesSQL)
			if res.ViewsSQL != "" {
				fmt.Fprint(app.Stdout, res.ViewsSQL)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&fromFile, "from-file", "", "Offline source SQL dump file (mysqldump --no-data or SQL Server DDL script)")
	f.StringVar(&sourceURI, "source", "", "Live source DB URI (mysql://, sqlserver://, or cloudsql://...)")
	f.StringVar(&sourceEngine, "source-engine", "mysql", "Source engine: mysql or sqlserver")
	f.StringVarP(&outDir, "out-dir", "o", "", "Directory to write 01_pre_data.sql..05_routines.sql & assessment reports")
	f.StringVar(&targetDialect, "target-dialect", "postgres", "Target dialect: postgres (Cloud SQL PG), alloydb, spanner-pg")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.BoolVar(&preserveCase, "preserve-case", false, "Preserve original MixedCase identifiers instead of idiomatic PG snake_case")
	f.BoolVar(&preserveDBO, "preserve-dbo", false, "Keep SQL Server `dbo` schema instead of mapping to --target-schema")
	f.BoolVar(&tinyInt1Bool, "tinyint1-as-bool", true, "Convert MySQL TINYINT(1) to PostgreSQL BOOLEAN")
	f.BoolVar(&jsonAsJSONB, "json-as-jsonb", true, "Convert MySQL JSON columns to PostgreSQL JSONB")
	f.BoolVar(&enumNative, "enum-as-type", true, "Convert MySQL ENUM to PostgreSQL CREATE TYPE ... AS ENUM")
	f.BoolVar(&concurrentIdxs, "concurrent-indexes", false, "Emit CREATE INDEX CONCURRENTLY in post-data DDL")
	f.BoolVar(&mssqlUniqNull, "preserve-mssql-unique-nulls", true, "Emit PG 15+ UNIQUE NULLS NOT DISTINCT for SQL Server unique constraints")
	f.BoolVar(&bin16UUID, "binary16-as-uuid", false, "Convert MySQL BINARY(16) columns to PostgreSQL UUID")
	f.BoolVar(&ciText, "ci-text", false, "Map varchar/text columns to PostgreSQL CITEXT for case-insensitive collation parity")
	f.BoolVar(&convertRoutines, "convert-routines", true, "Transpile MySQL/T-SQL stored procedures & functions into PL/pgSQL (05_routines.sql)")
	return cmd
}

func newAssessCmd(app *App) *cobra.Command {
	var (
		fromFile     string
		sourceURI    string
		sourceEngine string
		format       string
	)
	cmd := &cobra.Command{
		Use:   "assess",
		Short: "Generate a MySQL / SQL Server -> PostgreSQL migration readiness score (0..100) and remediation report",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ds, err := loadSourceSchema(cmd.Context(), fromFile, sourceURI, sourceEngine)
			if err != nil {
				return err
			}
			res := convert.ToPostgres(ds, convert.DefaultOptions())
			if app.JSONOutput || strings.EqualFold(format, "json") {
				return app.EmitJSON("assess", res.Assessment)
			}
			fmt.Fprint(app.Stdout, convert.RenderAssessmentMarkdown(res.Assessment))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&fromFile, "from-file", "", "Offline source SQL dump file")
	f.StringVar(&sourceURI, "source", "", "Live source DB URI (mysql://, sqlserver://, or cloudsql://...)")
	f.StringVar(&sourceEngine, "source-engine", "mysql", "Source engine: mysql or sqlserver")
	f.StringVar(&format, "format", "markdown", "Output format: markdown or json")
	return cmd
}

func newMigrateCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		targetURI    string
		sourceEngine string
		targetSchema string
		batchSize    int
		maxTPS       float64
		rateStr      string
		skipDDL      bool
		skipViews    bool
		verify       bool
		checkpoint   string
		resume       bool
	)

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "End-to-end live MySQL / SQL Server -> PostgreSQL migration (DDL, throttled load, sequences & verification)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}
			srcH, err := conn.Open(ctx, sourceURI, sourceEngine, 8)
			if err != nil {
				return fmt.Errorf("connecting source: %w", err)
			}
			defer srcH.Close()

			tgtH, err := conn.Open(ctx, targetURI, "postgres", 16)
			if err != nil {
				return fmt.Errorf("connecting target postgres: %w", err)
			}
			defer tgtH.Close()

			cp, err := transfer.LoadOrInitCheckpoint(checkpoint, "migrate", resume)
			if err != nil {
				return err
			}

			opts := convert.DefaultOptions()
			opts.TargetSchema = targetSchema

			rep, err := transfer.MigrateToPostgres(ctx, transfer.MigrateOptions{
				SourceDB:    srcH.DB,
				SourceEng:   srcH.Target.Engine,
				SourceName:  srcH.Target.Database,
				TargetDB:    tgtH.DB,
				ConvertOpts: opts,
				BatchSize:   batchSize,
				MaxTPS:      maxTPS,
				MaxRate:     rateBytes,
				SkipDDL:     skipDDL,
				SkipViews:   skipViews,
				Verify:      verify,
				Checkpoint:  cp,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("migrate", rep)
			}
			fmt.Fprintf(app.Stdout, "Migration complete (%s -> PostgreSQL): %d tables, %d rows in %.2fs (%.1f rows/s, verified=%v)\n",
				strings.ToUpper(string(srcH.Target.Engine)), rep.Transfer.TablesProcessed, rep.Transfer.TotalRows, rep.Transfer.DurationSec, rep.Transfer.AchievedTPS, rep.AllVerified)
			if !rep.AllVerified {
				return &ExitError{Code: 2, Err: fmt.Errorf("post-migration row-count verification found mismatches")}
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source MySQL or SQL Server URI (mysql://, sqlserver://, cloudsql://)")
	f.StringVar(&targetURI, "target", "", "Target PostgreSQL URI (postgres:// or cloudsql://)")
	f.StringVar(&sourceEngine, "source-engine", "", "Optional engine hint (mysql or sqlserver)")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.IntVar(&batchSize, "batch-size", 2000, "Rows per transactional batch insert")
	f.Float64Var(&maxTPS, "max-tps", 0, "Throttle source reads & target writes to at most N rows/sec (0 = unlimited)")
	f.StringVar(&rateStr, "rate", "", "Throttle throughput to max byte rate (e.g. 25MB/s)")
	f.BoolVar(&skipDDL, "skip-ddl", false, "Skip applying Pre-Data / Post-Data DDL (load data into pre-created tables)")
	f.BoolVar(&skipViews, "skip-views", false, "Skip applying translated views")
	f.BoolVar(&verify, "verify", true, "Verify exact row counts across all tables after migration")
	f.StringVar(&checkpoint, "checkpoint", ".csql-data-ckpt.json", "Checkpoint file path for crash-safe --resume")
	f.BoolVar(&resume, "resume", false, "Resume migration skipping completed tables in --checkpoint")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newVerifyCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		targetURI    string
		sourceEngine string
		targetEngine string
		targetSchema string
		deepMode     bool
		repairMode   bool
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify exact row-count parity OR --deep SHA-256 row-hash diffing (with optional --repair auto-heal)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			srcH, err := conn.Open(ctx, sourceURI, sourceEngine, 4)
			if err != nil {
				return err
			}
			defer srcH.Close()
			tgtH, err := conn.Open(ctx, targetURI, targetEngine, 4)
			if err != nil {
				return err
			}
			defer tgtH.Close()

			ds, err := catalog.Introspect(ctx, srcH.DB, srcH.Target.Engine, srcH.Target.Database)
			if err != nil {
				return err
			}
			opts := convert.DefaultOptions()
			opts.TargetSchema = targetSchema

			if deepMode || repairMode {
				dRep, err := verify.RunDeep(ctx, verify.DeepOptions{
					SourceDB:    srcH.DB,
					SourceEng:   srcH.Target.Engine,
					TargetDB:    tgtH.DB,
					TargetEng:   tgtH.Target.Engine,
					Tables:      ds.Tables,
					ConvertOpts: opts,
					Repair:      repairMode,
				})
				if err != nil {
					return err
				}
				if app.JSONOutput {
					if err := app.EmitJSON("verify", dRep); err != nil {
						return err
					}
					if !dRep.AllMatched {
						return &ExitError{Code: 2}
					}
					return nil
				}
				for _, tr := range dRep.Tables {
					tag := "PASS"
					if !tr.Matched {
						tag = "FAIL"
					}
					fmt.Fprintf(app.Stdout, "  [%s] %s -> %s: src=%d tgt=%d missing=%d mismatched=%d extra=%d repaired=%d\n",
						tag, tr.SourceTable, tr.TargetTable, tr.SourceRows, tr.TargetRows,
						len(tr.MissingInTarget), len(tr.MismatchedKeys), len(tr.ExtraInTarget), tr.RepairedRows)
				}
				if !dRep.AllMatched {
					return &ExitError{Code: 2, Err: fmt.Errorf("deep row-hash verification found drift")}
				}
				return nil
			}

			results, err := transfer.VerifyRowCounts(ctx, srcH.DB, srcH.Target.Engine, tgtH.DB, ds.Tables, opts)
			if err != nil {
				return err
			}
			allOK := true
			for _, r := range results {
				if !r.Matched {
					allOK = false
				}
			}
			if app.JSONOutput {
				if err := app.EmitJSON("verify", map[string]any{"allMatched": allOK, "tables": results}); err != nil {
					return err
				}
				if !allOK {
					return &ExitError{Code: 2}
				}
				return nil
			}
			for _, r := range results {
				tag := "PASS"
				if !r.Matched {
					tag = "FAIL"
				}
				fmt.Fprintf(app.Stdout, "  [%s] %s -> %s: source=%d target=%d\n", tag, r.SourceTable, r.TargetTable, r.SourceRows, r.TargetRows)
			}
			if !allOK {
				return &ExitError{Code: 2, Err: fmt.Errorf("verification mismatch detected")}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&targetURI, "target", "", "Target database URI")
	f.StringVar(&sourceEngine, "source-engine", "", "Optional source engine hint")
	f.StringVar(&targetEngine, "target-engine", "", "Optional target engine hint")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.BoolVar(&deepMode, "deep", false, "Run row-by-row SHA-256 content hash comparison by Primary Key")
	f.BoolVar(&repairMode, "repair", false, "Automatically upsert missing/drifted rows from source into target")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newSeedCmd(app *App) *cobra.Command {
	var (
		targetURI   string
		schemaFile  string
		engineRaw   string
		toDir       string
		formatStr   string
		compress    bool
		sizeStr     string
		rowsFlag    int64
		tpsFlag     float64
		rateStr     string
		concurrency int
		batchSize   int
		fanout      int
		skew        float64
		padBytes    int
		seedVal     uint64
		dryRun      bool
	)

	cmd := &cobra.Command{
		Use:   "seed",
		Short: "Generate & load FK-ordered synthetic data to hit a target --size (e.g. 10GB) & --tps / --rate",
		Example: `  # Estimate row counts for a 10GB dataset from a schema file (dry-run):
  csql-data seed --schema-file schema.sql --engine postgres --size 10GB --dry-run

  # Seed a live Cloud SQL Postgres DB with 2GB of data at max 25,000 rows/sec:
  csql-data seed --target "cloudsql://app@proj:us-central1:load-pg/app?iam=true" --size 2GB --tps 25000 --concurrency 16

  # Generate a 500MB gzipped CSV load-test dataset offline:
  csql-data seed --schema-file schema.sql --engine mysql --size 500MB --to-dir ./dataset --format csv --compress`,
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

			var (
				ds      catalog.DatabaseSchema
				liveH   *conn.Handle
				writer  datagen.BatchWriter
				closeFn func() error
			)

			if strings.TrimSpace(targetURI) != "" {
				liveH, err = conn.Open(ctx, targetURI, engineRaw, concurrency+2)
				if err != nil {
					return err
				}
				defer liveH.Close()
				ds, err = catalog.Introspect(ctx, liveH.DB, liveH.Target.Engine, liveH.Target.Database)
				if err != nil {
					return err
				}
				writer = &transfer.SQLBatchWriter{DB: liveH.DB, Engine: liveH.Target.Engine}
			} else if strings.TrimSpace(schemaFile) != "" {
				eng, eErr := conn.ParseEngine(engineRaw)
				if eErr != nil {
					return eErr
				}
				raw, rErr := os.ReadFile(schemaFile)
				if rErr != nil {
					return rErr
				}
				ds, err = catalog.ParseDDL(string(raw), eng)
				if err != nil {
					return err
				}
				if !dryRun {
					if strings.TrimSpace(toDir) == "" {
						return fmt.Errorf("specify --to-dir <dir> (or --dry-run) when seeding offline from --schema-file")
					}
					fmtKind, fErr := transfer.ParseFormat(formatStr)
					if fErr != nil {
						return fErr
					}
					fw, fErr := transfer.NewFileBatchWriter(toDir, fmtKind, compress)
					if fErr != nil {
						return fErr
					}
					writer = fw
					closeFn = fw.Close
				}
			} else {
				return fmt.Errorf("specify either --target <db-uri> or --schema-file <schema.sql>")
			}

			plan, err := datagen.BuildSeedPlan(ds.Tables, datagen.PlanOptions{
				TargetBytes: targetBytes,
				TargetRows:  rowsFlag,
				ChildFanout: fanout,
				MinRowBytes: int64(padBytes),
			})
			if err != nil {
				return err
			}

			if dryRun {
				if app.JSONOutput {
					return app.EmitJSON("seed", map[string]any{"dryRun": true, "plan": plan})
				}
				fmt.Fprintf(app.Stdout, "Seed Plan (dry-run): %d total rows (~%s)\n", plan.TotalRows, plan.EstTotalHuman)
				for _, tp := range plan.Tables {
					fmt.Fprintf(app.Stdout, "  • %-28s %10d rows  (~%d B/row, %s)\n", tp.Table, tp.Rows, tp.EstRowBytes, tp.EstTotalHuman)
				}
				return nil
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
				_ = closeFn()
			}
			if err != nil {
				return err
			}

			if app.JSONOutput {
				return app.EmitJSON("seed", map[string]any{"plan": plan, "report": rep})
			}
			fmt.Fprintf(app.Stdout, "Seed complete: %d rows (%s) in %.2fs — %.1f rows/s (%.2f MB/s) | batch p50=%.2fms p95=%.2fms p99=%.2fms\n",
				rep.RowsInserted, rep.BytesHuman, rep.DurationSec, rep.AchievedTPS, rep.AchievedMBps,
				rep.BatchLatency.P50Ms, rep.BatchLatency.P95Ms, rep.BatchLatency.P99Ms)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&targetURI, "target", "", "Live target database URI (postgres://, mysql://, sqlserver://, cloudsql://)")
	f.StringVar(&schemaFile, "schema-file", "", "Optional offline SQL DDL file for dry-run sizing or offline dataset generation")
	f.StringVar(&engineRaw, "engine", "postgres", "Engine when using --schema-file (postgres, mysql, sqlserver)")
	f.StringVar(&toDir, "to-dir", "", "Output directory when generating offline synthetic datasets")
	f.StringVar(&formatStr, "format", "csv", "Offline dataset format: csv, jsonl, sql")
	f.BoolVar(&compress, "compress", false, "Gzip-compress offline output files")
	f.StringVar(&sizeStr, "size", "", "Target dataset size (e.g. 500MB, 10GB, 1TB)")
	f.Int64Var(&rowsFlag, "rows", 0, "Explicit total row count across tables (alternative to --size)")
	f.Float64Var(&tpsFlag, "tps", 0, "Throttle insertion to at most N rows/sec (0 = max speed)")
	f.StringVar(&rateStr, "rate", "", "Throttle insertion to max byte rate (e.g. 50MB/s)")
	f.IntVar(&concurrency, "concurrency", 8, "Number of concurrent generator/loader worker goroutines")
	f.IntVar(&batchSize, "batch-size", 1000, "Rows per batch insert")
	f.IntVar(&fanout, "child-fanout", 4, "Row ratio multiplier for child FK tables vs parent tables")
	f.Float64Var(&skew, "skew", 0.0, "Optional Zipf-like hot-key skew factor on FK columns (e.g. 1.2)")
	f.IntVar(&padBytes, "row-bytes", 0, "Optional minimum byte padding per row for exact storage sizing tests")
	f.Uint64Var(&seedVal, "seed", 42, "Deterministic PRNG seed")
	f.BoolVar(&dryRun, "dry-run", false, "Print computed table row counts and estimated storage footprint without writing")
	return cmd
}

func newLoadCmd(app *App) *cobra.Command {
	var (
		targetURI   string
		engineRaw   string
		tableName   string
		duration    time.Duration
		tps         float64
		concurrency int
		readRatio   float64
		profileStr  string
	)
	cmd := &cobra.Command{
		Use:   "load",
		Short: "Run a sustained throughput OLTP load test (--profile steady|ramp|burst|soak|contention) with p50/p95/p99 latency",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			prof, err := datagen.ParseLoadProfile(profileStr)
			if err != nil {
				return err
			}
			h, err := conn.Open(ctx, targetURI, engineRaw, concurrency+4)
			if err != nil {
				return err
			}
			defer h.Close()

			readSQL := "SELECT 1"
			if tableName != "" {
				readSQL = fmt.Sprintf("SELECT * FROM %s LIMIT 1", tableName)
				if h.Target.Engine == conn.EngineSQLServer {
					readSQL = fmt.Sprintf("SELECT TOP (1) * FROM %s", tableName)
				}
			}

			rep, err := datagen.RunLoadTest(ctx, datagen.LoadTestOptions{
				Duration:    duration,
				Concurrency: concurrency,
				TargetTPS:   tps,
				ReadRatio:   readRatio,
				Profile:     prof,
				Op: func(opCtx context.Context, _ int, isWrite bool) error {
					if isWrite {
						_, err := h.DB.ExecContext(opCtx, "SELECT 1")
						return err
					}
					var sink any
					return h.DB.QueryRowContext(opCtx, readSQL).Scan(&sink)
				},
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("load", rep)
			}
			fmt.Fprintf(app.Stdout, "Load Test (%s): %d ops (%d reads, %d writes, %d errors) — %.1f TPS | p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms\n",
				duration, rep.TotalOps, rep.ReadOps, rep.WriteOps, rep.ErrorCount, rep.AchievedTPS,
				rep.Latency.P50Ms, rep.Latency.P95Ms, rep.Latency.P99Ms, rep.Latency.MaxMs)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&targetURI, "target", "", "Target database URI (postgres://, mysql://, sqlserver://, cloudsql://)")
	f.StringVar(&engineRaw, "engine", "", "Optional engine hint")
	f.StringVar(&tableName, "table", "", "Optional table to target for read/write probes")
	f.DurationVar(&duration, "duration", 30*time.Second, "Load test duration (e.g. 30s, 5m)")
	f.Float64Var(&tps, "tps", 500, "Target throughput in operations/sec (0 = unlimited)")
	f.IntVar(&concurrency, "concurrency", 16, "Concurrent worker goroutines")
	f.Float64Var(&readRatio, "read-ratio", 0.7, "Fraction of read operations (0.0..1.0; remainder are writes)")
	f.StringVar(&profileStr, "profile", "steady", "Traffic shape profile: steady, ramp, burst, soak, contention")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newExportCmd(app *App) *cobra.Command {
	var (
		sourceURI  string
		engineRaw  string
		outDir     string
		formatStr  string
		compress   bool
		tablesFlag []string
		whereFlag  string
		batchSize  int
		maxTPS     float64
		rateStr    string
		checkpoint string
		resume     bool
	)
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Stream database tables to CSV, JSONL, or SQL files (with gzip, rate limiting & resume checkpoints)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			fmtKind, err := transfer.ParseFormat(formatStr)
			if err != nil {
				return err
			}
			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}
			h, err := conn.Open(ctx, sourceURI, engineRaw, 8)
			if err != nil {
				return err
			}
			defer h.Close()

			ds, err := catalog.Introspect(ctx, h.DB, h.Target.Engine, h.Target.Database)
			if err != nil {
				return err
			}
			selected := filterTables(ds.Tables, tablesFlag)
			cp, err := transfer.LoadOrInitCheckpoint(checkpoint, "export", resume)
			if err != nil {
				return err
			}

			if fmtKind == transfer.FormatParquet {
				st, sErr := storage.Open(ctx, outDir, "")
				if sErr != nil {
					return sErr
				}
				defer st.Close()
				pw := parquetio.NewParquetBatchWriter(ctx, st)
				rep, err := transfer.ExportToWriter(ctx, transfer.ExportOptions{
					DB:         h.DB,
					Engine:     h.Target.Engine,
					Tables:     selected,
					Format:     fmtKind,
					BatchSize:  batchSize,
					MaxTPS:     maxTPS,
					MaxRate:    rateBytes,
					Where:      whereFlag,
					Checkpoint: cp,
				}, pw)
				if cErr := pw.Close(); cErr != nil && err == nil {
					err = cErr
				}
				if err != nil {
					return err
				}
				if app.JSONOutput {
					return app.EmitJSON("export", rep)
				}
				fmt.Fprintf(app.Stdout, "Parquet export complete -> %s: %d tables (%d skipped), %d rows in %.2fs\n",
					outDir, rep.TablesProcessed, rep.TablesSkipped, rep.TotalRows, rep.DurationSec)
				return nil
			}

			if _, _, isGCS := storage.ParseGCSURI(outDir); isGCS {
				st, sErr := storage.Open(ctx, outDir, "")
				if sErr != nil {
					return sErr
				}
				defer st.Close()
				sw, sErr := transfer.NewStoreBatchWriter(ctx, st, fmtKind, compress)
				if sErr != nil {
					return sErr
				}
				// Stream directly to GCS using portable/transfer ExportToWriter
				rep, err := transfer.ExportToWriter(ctx, transfer.ExportOptions{
					DB:         h.DB,
					Engine:     h.Target.Engine,
					Tables:     selected,
					Format:     fmtKind,
					Compress:   compress,
					BatchSize:  batchSize,
					MaxTPS:     maxTPS,
					MaxRate:    rateBytes,
					Where:      whereFlag,
					Checkpoint: cp,
				}, sw)
				if cErr := sw.Close(); cErr != nil && err == nil {
					err = cErr
				}
				if err != nil {
					return err
				}
				if app.JSONOutput {
					return app.EmitJSON("export", rep)
				}
				fmt.Fprintf(app.Stdout, "Export complete -> %s: %d tables (%d skipped), %d rows in %.2fs\n",
					outDir, rep.TablesProcessed, rep.TablesSkipped, rep.TotalRows, rep.DurationSec)
				return nil
			}

			rep, err := transfer.Export(ctx, transfer.ExportOptions{
				DB:         h.DB,
				Engine:     h.Target.Engine,
				Tables:     selected,
				OutDir:     outDir,
				Format:     fmtKind,
				Compress:   compress,
				BatchSize:  batchSize,
				MaxTPS:     maxTPS,
				MaxRate:    rateBytes,
				Where:      whereFlag,
				Checkpoint: cp,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("export", rep)
			}
			fmt.Fprintf(app.Stdout, "Export complete: %d tables (%d skipped), %d rows in %.2fs (%.1f rows/s) -> %s\n",
				rep.TablesProcessed, rep.TablesSkipped, rep.TotalRows, rep.DurationSec, rep.AchievedTPS, outDir)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&engineRaw, "engine", "", "Optional engine hint")
	f.StringVarP(&outDir, "out-dir", "o", "./export", "Output directory or GCS URI (gs://bucket/prefix)")
	f.StringVar(&formatStr, "format", "csv", "Export format: csv, jsonl, sql, parquet")
	f.BoolVar(&compress, "compress", false, "Gzip-compress exported files")
	f.StringSliceVar(&tablesFlag, "tables", nil, "Optional list of specific table names to export")
	f.StringVar(&whereFlag, "where", "", "Optional SQL WHERE clause filter")
	f.IntVar(&batchSize, "batch-size", 2000, "Rows per streaming batch")
	f.Float64Var(&maxTPS, "max-tps", 0, "Throttle export reads to at most N rows/sec")
	f.StringVar(&rateStr, "rate", "", "Throttle export to max byte rate (e.g. 25MB/s)")
	f.StringVar(&checkpoint, "checkpoint", ".csql-data-ckpt.json", "Checkpoint file for --resume")
	f.BoolVar(&resume, "resume", false, "Skip tables already completed in --checkpoint")
	_ = cmd.MarkFlagRequired("source")
	return cmd
}

func newImportCmd(app *App) *cobra.Command {
	var (
		targetURI string
		engineRaw string
		filePath  string
		tableName string
		schemaStr string
		formatStr string
		batchSize int
		maxTPS    float64
		rateStr   string
		truncate  bool
	)
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Stream a CSV or JSONL file (optionally .gz) into PostgreSQL, MySQL, or SQL Server with throttling",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			fmtKind, err := transfer.ParseFormat(formatStr)
			if err != nil {
				return err
			}
			rateBytes, err := datagen.ParseByteSize(rateStr)
			if err != nil {
				return err
			}
			h, err := conn.Open(ctx, targetURI, engineRaw, 8)
			if err != nil {
				return err
			}
			defer h.Close()

			if truncate {
				if _, err := h.DB.ExecContext(ctx, "TRUNCATE TABLE "+tableName); err != nil {
					return fmt.Errorf("truncating %s: %w", tableName, err)
				}
			}

			writer := &transfer.SQLBatchWriter{DB: h.DB, Engine: h.Target.Engine}
			throttle := datagen.NewThrottle(maxTPS, rateBytes)
			start := time.Now()

			importBatch := func(cols []string, rows [][]any) error {
				if err := throttle.Wait(ctx, len(rows), len(rows)*128); err != nil {
					return err
				}
				tbl := catalog.Table{Schema: schemaStr, Name: tableName, Columns: make([]catalog.Column, len(cols))}
				for i, c := range cols {
					tbl.Columns[i] = catalog.Column{Name: c}
				}
				return writer.WriteBatch(ctx, tbl, rows)
			}

			var totalRows int64
			if bucket, objPath, isGCS := storage.ParseGCSURI(filePath); isGCS {
				st, sErr := storage.NewGCSStore(ctx, bucket, "", "")
				if sErr != nil {
					return sErr
				}
				defer st.Close()
				rc, rErr := st.OpenReader(ctx, objPath)
				if rErr != nil {
					return rErr
				}
				defer rc.Close()
				if fmtKind == transfer.FormatParquet {
					totalRows, err = parquetio.ReadParquetRows(rc, batchSize, importBatch)
				} else {
					totalRows, err = transfer.ReadRowsFromReader(rc, strings.HasSuffix(strings.ToLower(objPath), ".gz"), fmtKind, batchSize, importBatch)
				}
			} else if fmtKind == transfer.FormatParquet {
				f, oErr := os.Open(filePath)
				if oErr != nil {
					return oErr
				}
				defer f.Close()
				totalRows, err = parquetio.ReadParquetRows(f, batchSize, importBatch)
			} else {
				totalRows, err = transfer.ReadRowsFromFile(filePath, fmtKind, batchSize, importBatch)
			}
			if err != nil {
				return err
			}
			elapsed := time.Since(start).Seconds()
			if elapsed <= 0 {
				elapsed = 0.0001
			}
			rep := map[string]any{
				"table":              tableName,
				"file":               filePath,
				"rowsImported":       totalRows,
				"durationSeconds":    float64(int64(elapsed*100+0.5)) / 100,
				"achievedRowsPerSec": float64(int64((float64(totalRows)/elapsed)*100+0.5)) / 100,
			}
			if app.JSONOutput {
				return app.EmitJSON("import", rep)
			}
			fmt.Fprintf(app.Stdout, "Import complete: %d rows into %s in %.2fs (%.1f rows/s)\n",
				totalRows, tableName, elapsed, float64(totalRows)/elapsed)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&targetURI, "target", "", "Target database URI")
	f.StringVar(&engineRaw, "engine", "", "Optional engine hint")
	f.StringVarP(&filePath, "file", "f", "", "Input CSV or JSONL file (supports .gz)")
	f.StringVar(&tableName, "table", "", "Target table name")
	f.StringVar(&schemaStr, "schema", "public", "Target schema name")
	f.StringVar(&formatStr, "format", "csv", "Input format: csv, jsonl, parquet")
	f.IntVar(&batchSize, "batch-size", 2000, "Rows per transactional batch")
	f.Float64Var(&maxTPS, "max-tps", 0, "Throttle import to max rows/sec")
	f.StringVar(&rateStr, "rate", "", "Throttle import to max byte rate (e.g. 50MB/s)")
	f.BoolVar(&truncate, "truncate", false, "TRUNCATE target table before importing")
	_ = cmd.MarkFlagRequired("target")
	_ = cmd.MarkFlagRequired("file")
	_ = cmd.MarkFlagRequired("table")
	return cmd
}

func filterTables(all []catalog.Table, names []string) []catalog.Table {
	if len(names) == 0 {
		return all
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[strings.ToLower(strings.TrimSpace(n))] = true
	}
	var out []catalog.Table
	for _, t := range all {
		if want[strings.ToLower(t.Name)] {
			out = append(out, t)
		}
	}
	return out
}
