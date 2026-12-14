package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/cdc"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/replay"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/subset"
	"github.com/spf13/cobra"
)

func newSubsetCmd(app *App) *cobra.Command {
	var (
		sourceURI   string
		engineRaw   string
		outURI      string
		percent     float64
		maskPII     bool
		sanitize    bool
		salt        string
		gcsEndpoint string
	)
	cmd := &cobra.Command{
		Use:   "subset",
		Short: "Extract an FK-consistent percentage slice of production data with deterministic PII anonymization (local or gs://)",
		Example: `  csql-data subset --source "postgres://..." --percent 5 --mask-pii --out gs://staging-seeds/prod-5pct
  csql-data subset --source sqlite://prod.db --percent 20 --mask-pii --out ./staging-bundle`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			h, err := conn.Open(ctx, sourceURI, engineRaw, 4)
			if err != nil {
				return err
			}
			defer h.Close()

			st, err := storage.Open(ctx, outURI, gcsEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()

			rep, err := subset.Run(ctx, subset.Options{
				SourceDB: h.DB,
				Engine:   h.Target.Engine,
				Database: h.Target.Database,
				Store:    st,
				Percent:  percent,
				MaskPII:  maskPII,
				Sanitize: sanitize,
				Salt:     salt,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("subset", rep)
			}
			fmt.Fprintf(app.Stdout, "Subset complete (%.1f%%, maskPII=%v): %d tables, %d rows (%d PII cells anonymized) -> %s\n",
				rep.Percent, rep.MaskPII, rep.TotalTables, rep.TotalRows, rep.PIICellsMasked, rep.ManifestPath)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI (postgres://, mysql://, sqlserver://, sqlite://, cloudsql://)")
	f.StringVar(&engineRaw, "engine", "", "Optional source engine hint")
	f.StringVarP(&outURI, "out", "o", "", "Output portable bundle directory or GCS URI (./dir or gs://bucket/prefix)")
	f.Float64Var(&percent, "percent", 10, "Percentage of root table rows to sample (1..100; child tables preserve FK integrity)")
	f.BoolVar(&maskPII, "mask-pii", true, "Deterministically anonymize flat AND nested JSON/JSONB PII fields")
	f.BoolVar(&sanitize, "sanitize", true, "Strip NUL bytes, repair invalid UTF-8, and map MySQL zero dates to NULL in transit")
	f.StringVar(&salt, "salt", "", "Optional salt for deterministic pseudonymization")
	f.StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint")
	f.StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}

func newReplayCmd(app *App) *cobra.Command {
	var (
		logFile      string
		sourceEngine string
		targetURI    string
		targetEngine string
		concurrency  int
		readOnly     bool
		translate    bool
		tps          float64
	)
	cmd := &cobra.Command{
		Use:   "replay",
		Short: "Translate & shadow-replay captured MySQL/SQL Server query logs against target PostgreSQL to measure compatibility & p99 latency",
		Example: `  csql-data replay --log-file ./mysql-queries.jsonl --source-engine mysql --target "postgres://localhost:5432/app" --read-only`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			srcEng, err := conn.ParseEngine(sourceEngine)
			if err != nil {
				return err
			}
			f, err := os.Open(logFile)
			if err != nil {
				return err
			}
			defer f.Close()
			queries, err := replay.ParseQueryLog(f)
			if err != nil {
				return err
			}

			h, err := conn.Open(ctx, targetURI, targetEngine, concurrency+2)
			if err != nil {
				return err
			}
			defer h.Close()
			if h.Target.Engine == conn.EngineSQLite {
				concurrency = 1
			}

			rep, err := replay.Run(ctx, replay.Options{
				SourceEngine: srcEng,
				TargetDB:     h.DB,
				TargetEngine: h.Target.Engine,
				Queries:      queries,
				Concurrency:  concurrency,
				ReadOnly:     readOnly,
				Translate:    translate,
				TargetTPS:    tps,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("replay", rep)
			}
			fmt.Fprintln(app.Stdout, rep.SummaryLine())
			for _, fl := range rep.Failures {
				fmt.Fprintf(app.Stdout, "  [FAIL] %s\n         Err: %s\n", fl.TranslatedSQL, fl.Error)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&logFile, "log-file", "", "Captured query log file (JSONL or line-delimited SQL)")
	f.StringVar(&sourceEngine, "source-engine", "mysql", "Source engine of captured queries (mysql, sqlserver, postgres)")
	f.StringVar(&targetURI, "target", "", "Target database URI to shadow-replay against")
	f.StringVar(&targetEngine, "target-engine", "", "Optional target engine hint")
	f.IntVar(&concurrency, "concurrency", 4, "Concurrent replay workers")
	f.BoolVar(&readOnly, "read-only", true, "Skip INSERT/UPDATE/DELETE/DDL statements during safe shadow replay")
	f.BoolVar(&translate, "translate", true, "Translate MySQL/T-SQL idioms (TOP, ISNULL, IFNULL, LIMIT a,b) before replay")
	f.Float64Var(&tps, "tps", 0, "Optional replay rate ceiling (queries/sec)")
	_ = cmd.MarkFlagRequired("log-file")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newSyncCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		targetURI    string
		sourceEngine string
		targetEngine string
		targetSchema string
		watermarkCol string
		syncMode     string
		stateFile    string
		continuous   bool
		pollInterval time.Duration
		maxCycles    int
	)
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Incremental CDC delta sync (watermark-cursor upserts) to keep target PostgreSQL caught up before cutover",
		Example: `  csql-data sync --source "mysql://..." --target "cloudsql://..." --watermark-col updated_at --continuous --poll 2s`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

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

			cOpts := convert.DefaultOptions()
			cOpts.TargetSchema = targetSchema

			if strings.EqualFold(syncMode, "cdc") && srcH.Target.Engine == conn.EngineSQLite {
				ds, err := catalog.Introspect(ctx, srcH.DB, srcH.Target.Engine, srcH.Target.Database)
				if err != nil {
					return err
				}
				for _, tbl := range ds.Tables {
					if !strings.HasPrefix(tbl.Name, "_csql_") && len(tbl.PrimaryKey) > 0 {
						_ = cdc.InstallSQLiteCDCTriggers(ctx, srcH.DB, tbl)
					}
				}
				events, err := cdc.ReadSQLiteCDCEvents(ctx, srcH.DB, 0)
				if err != nil {
					return err
				}
				ins, upd, del, err := cdc.ApplyChangeEvents(ctx, tgtH.DB, tgtH.Target.Engine, events)
				if err != nil {
					return err
				}
				out := map[string]any{"mode": "cdc", "events": len(events), "inserts": ins, "updates": upd, "deletes": del}
				if app.JSONOutput {
					return app.EmitJSON("sync", out)
				}
				fmt.Fprintf(app.Stdout, "Native CDC Sync complete: %d events (inserts=%d updates=%d hardDeletes=%d)\n", len(events), ins, upd, del)
				return nil
			}

			rep, err := cdc.Run(ctx, cdc.SyncOptions{
				SourceDB:     srcH.DB,
				SourceEng:    srcH.Target.Engine,
				SourceName:   srcH.Target.Database,
				TargetDB:     tgtH.DB,
				TargetEng:    tgtH.Target.Engine,
				ConvertOpts:  cOpts,
				WatermarkCol: watermarkCol,
				StateFile:    stateFile,
				Continuous:   continuous,
				PollInterval: pollInterval,
				MaxCycles:    maxCycles,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("sync", rep)
			}
			fmt.Fprintf(app.Stdout, "CDC Sync complete: %d cycle(s), %d tables, %d delta events applied in %.2fs\n",
				rep.Cycles, rep.TablesSynced, rep.EventsApplied, rep.DurationSec)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&targetURI, "target", "", "Target database URI")
	f.StringVar(&sourceEngine, "source-engine", "", "Optional source engine hint")
	f.StringVar(&targetEngine, "target-engine", "", "Optional target engine hint")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.StringVar(&watermarkCol, "watermark-col", "updated_at", "Monotonic watermark column (falls back to updated_at/created_at/PK)")
	f.StringVar(&syncMode, "mode", "watermark", "CDC sync mode: watermark (default) or cdc (native INSERT/UPDATE/hard-DELETE stream)")
	f.StringVar(&stateFile, "state-file", ".csql-data-cdc.json", "Durable CDC cursor checkpoint file")
	f.BoolVar(&continuous, "continuous", false, "Continuously poll & apply incremental deltas until interrupted")
	f.DurationVar(&pollInterval, "poll", 2*time.Second, "Polling interval when --continuous is set")
	f.IntVar(&maxCycles, "max-cycles", 0, "Optional max sync cycles when --continuous is set (0 = unlimited)")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}
