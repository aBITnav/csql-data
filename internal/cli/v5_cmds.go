package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aBITnav/csql-data/internal/a2a"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/drdrill"
	"github.com/aBITnav/csql-data/internal/embed"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/fuzzer"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/lakehouse"
	"github.com/aBITnav/csql-data/internal/preview"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/spf13/cobra"
)

func newSandboxCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "sandbox",
		Short: "Pre-action database snapshots, token-efficient row/schema diffs & one-call rollbacks for AI agents",
	}

	var (
		sourceURI string
		storeDir  string
		name      string
		maxSample int
	)

	snapCmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Capture a named pre-action checkpoint of a database",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()
			meta, err := sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
				DB:         h.DB,
				Engine:     h.Target.Engine,
				Database:   h.Target.Database,
				SQLiteFile: h.Target.Raw,
				StoreDir:   storeDir,
				Name:       name,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("sandbox.snapshot", meta)
			}
			fmt.Fprintf(app.Stdout, "Snapshot %q saved (%d tables, %d rows, hash=%s)\n", meta.Name, meta.TotalTables, meta.TotalRows, meta.StateHash[:12])
			return nil
		},
	}
	snapCmd.Flags().StringVar(&sourceURI, "source", "", "Target database URI")
	snapCmd.Flags().StringVar(&storeDir, "store-dir", ".csql-sandboxes", "Snapshot directory")
	snapCmd.Flags().StringVar(&name, "name", "", "Snapshot name")
	_ = snapCmd.MarkFlagRequired("source")
	_ = snapCmd.MarkFlagRequired("name")

	var diffSrc, diffStore, diffName string
	diffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Compute a compact schema & row-level delta between a saved snapshot and the live database",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, diffSrc, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()
			rep, err := sandbox.Diff(ctx, h.DB, h.Target.Engine, h.Target.Database, diffStore, diffName, maxSample)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("sandbox.diff", rep)
			}
			fmt.Fprintf(app.Stdout, "Sandbox Diff (%s): identical=%v | tablesAdded=%d tablesDropped=%d changedTables=%d\n",
				rep.SnapshotName, rep.Identical, len(rep.TablesAdded), len(rep.TablesDropped), len(rep.TableDiffs))
			return nil
		},
	}
	diffCmd.Flags().StringVar(&diffSrc, "source", "", "Target database URI")
	diffCmd.Flags().StringVar(&diffStore, "store-dir", ".csql-sandboxes", "Snapshot directory")
	diffCmd.Flags().StringVar(&diffName, "name", "", "Baseline snapshot name")
	diffCmd.Flags().IntVar(&maxSample, "max-sample", 20, "Max sample rows per table diff")
	_ = diffCmd.MarkFlagRequired("source")
	_ = diffCmd.MarkFlagRequired("name")

	var restSrc, restStore, restName string
	restCmd := &cobra.Command{
		Use:   "restore",
		Short: "Roll back a database to a previously saved snapshot in one call",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, restSrc, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()
			rep, err := sandbox.Restore(ctx, h.DB, h.Target.Engine, restStore, restName, "")
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("sandbox.restore", rep)
			}
			fmt.Fprintf(app.Stdout, "Restored snapshot %q (%s, %d rows in %.3fs)\n", rep.SnapshotName, rep.Mode, rep.RestoredRows, rep.DurationSec)
			return nil
		},
	}
	restCmd.Flags().StringVar(&restSrc, "source", "", "Target database URI")
	restCmd.Flags().StringVar(&restStore, "store-dir", ".csql-sandboxes", "Snapshot directory")
	restCmd.Flags().StringVar(&restName, "name", "", "Snapshot name to restore")
	_ = restCmd.MarkFlagRequired("source")
	_ = restCmd.MarkFlagRequired("name")

	var listStore string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List saved sandbox snapshots",
		RunE: func(_ *cobra.Command, _ []string) error {
			snaps, err := sandbox.List(listStore)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("sandbox.list", snaps)
			}
			fmt.Fprintf(app.Stdout, "Found %d snapshot(s) in %s\n", len(snaps), listStore)
			for _, m := range snaps {
				fmt.Fprintf(app.Stdout, "  - %-24s tables=%d rows=%d hash=%s\n", m.Name, m.TotalTables, m.TotalRows, m.StateHash[:12])
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listStore, "store-dir", ".csql-sandboxes", "Snapshot directory")

	root.AddCommand(snapCmd, diffCmd, restCmd, listCmd)
	return root
}

func newEvalMigrationCmd(app *App) *cobra.Command {
	var (
		sourceURI      string
		upFile         string
		downFile       string
		assertionsFile string
		failOnLocks    bool
	)
	cmd := &cobra.Command{
		Use:   "eval-migration",
		Short: "Evaluate up.sql + down.sql for PostgreSQL lock hazards, SQL assertions & byte-for-byte reversibility",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			upSQL, err := evalmig.LoadSQLFile(upFile)
			if err != nil {
				return err
			}
			downSQL, err := evalmig.LoadSQLFile(downFile)
			if err != nil {
				return err
			}
			var assertions []evalmig.Assertion
			if assertionsFile != "" {
				raw, err := os.ReadFile(assertionsFile)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(raw, &assertions); err != nil {
					return fmt.Errorf("parsing assertions JSON: %w", err)
				}
			}

			h, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()

			rep, err := evalmig.Run(ctx, evalmig.Options{
				DB:          h.DB,
				Engine:      h.Target.Engine,
				Database:    h.Target.Database,
				UpSQL:       upSQL,
				DownSQL:     downSQL,
				Assertions:  assertions,
				FailOnLocks: failOnLocks,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("eval-migration", rep)
			}
			fmt.Fprintf(app.Stdout, "Migration Eval: passed=%v | reversible=%v | lockHazards=%d | assertions=%d (%.3fs)\n",
				rep.Passed, rep.Reversible, len(rep.LockHazards), len(rep.AssertionResults), rep.DurationSec)
			if !rep.Passed {
				return &ExitError{Code: 1, Err: fmt.Errorf("migration evaluation failed (%d errors, %d lock hazards)", len(rep.Errors), len(rep.LockHazards))}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Sandbox target DB URI")
	f.StringVar(&upFile, "up", "", "Path to up.sql migration script")
	f.StringVar(&downFile, "down", "", "Optional path to down.sql rollback script")
	f.StringVar(&assertionsFile, "assertions", "", "Optional JSON file containing [{name, query, expected}] assertions")
	f.BoolVar(&failOnLocks, "fail-on-locks", true, "Fail evaluation on BLOCKER PostgreSQL lock hazards")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("up")
	return cmd
}

func newFuzzCmd(app *App) *cobra.Command {
	var (
		targetURI    string
		rowsPerTable int
		seed         int64
		startID      int64
	)
	cmd := &cobra.Command{
		Use:   "fuzz",
		Short: "Deterministic schema-aware adversarial boundary-value fuzzer (NULLs, UTF-8/emoji/CJK/RTL, SQL edges, leap days, INT limits)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, targetURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()

			rep, err := fuzzer.Run(ctx, fuzzer.Options{
				DB:           h.DB,
				Engine:       h.Target.Engine,
				Database:     h.Target.Database,
				RowsPerTable: rowsPerTable,
				Seed:         seed,
				StartID:      startID,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("fuzz", rep)
			}
			fmt.Fprintf(app.Stdout, "Fuzz complete: %d table(s), %d boundary rows inserted, %d constraint rejections (%d categories) in %.3fs\n",
				rep.TablesFuzzed, rep.RowsInserted, rep.ConstraintRejected, len(rep.CategoriesExercised), rep.DurationSec)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&targetURI, "target", "", "Target database URI to fuzz")
	f.IntVar(&rowsPerTable, "rows", 25, "Adversarial boundary rows generated per table")
	f.Int64Var(&seed, "seed", 2026, "Deterministic random seed")
	f.Int64Var(&startID, "start-id", 100000, "Starting PK ID offset")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newServeA2ACmd(app *App) *cobra.Command {
	var (
		addr    string
		baseURL string
	)
	cmd := &cobra.Command{
		Use:   "serve-a2a",
		Short: "Start an Agent2Agent (A2A) async HTTP task server (/.well-known/agent.json, /a2a, SSE events & Prometheus /metrics)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if baseURL == "" {
				baseURL = "http://" + addr
			}
			srv := a2a.NewServer(baseURL)
			httpSrv := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shCtx)
			}()
			fmt.Fprintf(app.Stdout, "csql-data A2A server listening on %s (card: %s/.well-known/agent.json)\n", addr, baseURL)
			err := httpSrv.ListenAndServe()
			if err != nil && err != http.ErrServerClosed {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8090", "Listen address")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "Public base URL advertised in Agent Card")
	return cmd
}

func newPreviewCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "preview",
		Short: "Sub-minute ephemeral PR preview database branching for Cloud SQL & local CI (hydrate golden bundle + migrate + teardown)",
	}

	var (
		prNum         int
		slug          string
		goldenURI     string
		gcsEndpoint   string
		sharedBase    string
		registryDir   string
		migrationsDir string
	)
	upCmd := &cobra.Command{
		Use:   "up",
		Short: "Provision an isolated PR preview database branch hydrated from an anonymized golden bundle",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			br, err := preview.Up(ctx, preview.UpOptions{
				PRNumber:      prNum,
				Slug:          slug,
				GoldenURI:     goldenURI,
				GCSEndpoint:   gcsEndpoint,
				SharedBaseURI: sharedBase,
				RegistryDir:   registryDir,
				MigrationsDir: migrationsDir,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("preview.up", br)
			}
			fmt.Fprintf(app.Stdout, "Preview branch %q ready in %.3fs: %d rows hydrated, %d migrations applied -> %s\n",
				br.Name, br.DurationSec, br.RowsHydrated, len(br.MigrationsApplied), br.DSN)
			return nil
		},
	}
	upCmd.Flags().IntVar(&prNum, "pr", 0, "Pull request number")
	upCmd.Flags().StringVar(&slug, "slug", "", "Optional branch slug")
	upCmd.Flags().StringVar(&goldenURI, "golden", "", "Golden anonymized csdp/v1 bundle dir or gs:// URI")
	upCmd.Flags().StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint")
	upCmd.Flags().StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	upCmd.Flags().StringVar(&sharedBase, "shared-base", "", "Optional shared Cloud SQL/PG URI (omit for instant local SQLite branch)")
	upCmd.Flags().StringVar(&registryDir, "registry-dir", ".csql-previews", "Preview registry directory")
	upCmd.Flags().StringVar(&migrationsDir, "migrations", "", "Optional folder of ordered *.sql PR migrations")
	_ = upCmd.MarkFlagRequired("pr")

	var downPR int
	var downReg, downShared string
	downCmd := &cobra.Command{
		Use:   "down",
		Short: "Tear down an ephemeral PR preview branch cleanly",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			br, err := preview.Down(ctx, downReg, downPR, downShared)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("preview.down", br)
			}
			fmt.Fprintf(app.Stdout, "Tore down preview branch %q (PR #%d)\n", br.Name, br.PRNumber)
			return nil
		},
	}
	downCmd.Flags().IntVar(&downPR, "pr", 0, "Pull request number")
	downCmd.Flags().StringVar(&downReg, "registry-dir", ".csql-previews", "Preview registry directory")
	downCmd.Flags().StringVar(&downShared, "shared-base", "", "Shared Cloud SQL/PG URI (if schema-based preview)")
	_ = downCmd.MarkFlagRequired("pr")

	var listReg string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active PR preview branches",
		RunE: func(_ *cobra.Command, _ []string) error {
			branches, err := preview.List(listReg)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("preview.list", branches)
			}
			fmt.Fprintf(app.Stdout, "Active preview branches: %d\n", len(branches))
			for _, b := range branches {
				fmt.Fprintf(app.Stdout, "  - PR #%-5d %-24s rows=%-8d dsn=%s\n", b.PRNumber, b.Name, b.RowsHydrated, b.DSN)
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listReg, "registry-dir", ".csql-previews", "Preview registry directory")

	var ciProvider, ciGolden, ciSecret string
	emitCICmd := &cobra.Command{
		Use:   "emit-ci",
		Short: "Generate ready-to-commit GitHub Actions or Cloud Build PR preview YAML",
		RunE: func(_ *cobra.Command, _ []string) error {
			if strings.EqualFold(ciProvider, "cloudbuild") {
				fmt.Fprint(app.Stdout, preview.EmitCloudBuild(ciGolden))
				return nil
			}
			fmt.Fprint(app.Stdout, preview.EmitGitHubAction(ciGolden, ciSecret))
			return nil
		},
	}
	emitCICmd.Flags().StringVar(&ciProvider, "provider", "github", "CI provider (github or cloudbuild)")
	emitCICmd.Flags().StringVar(&ciGolden, "golden", "gs://my-staging-seeds/golden-5pct", "Golden bundle GCS URI")
	emitCICmd.Flags().StringVar(&ciSecret, "secret", "SHARED_DEV_CLOUDSQL_URI", "GitHub Actions secret name")

	root.AddCommand(upCmd, downCmd, listCmd, emitCICmd)
	return root
}

func newLakehouseCmd(app *App) *cobra.Command {
	var (
		sourceURI      string
		outURI         string
		gcsEndpoint    string
		partitionCol   string
		targetFileRows int
		bqProject      string
		bqDataset      string
		bqConn         string
	)
	cmd := &cobra.Command{
		Use:   "lakehouse",
		Short: "Export Cloud SQL tables directly to right-sized Hive-partitioned Parquet + Apache Iceberg v2 metadata & BigLake DDL",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			h, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()
			st, err := storage.Open(ctx, outURI, gcsEndpoint)
			if err != nil {
				return err
			}
			defer st.Close()

			rep, err := lakehouse.Export(ctx, lakehouse.Options{
				SourceDB:       h.DB,
				Engine:         h.Target.Engine,
				Database:       h.Target.Database,
				Store:          st,
				PartitionCol:   partitionCol,
				TargetFileRows: targetFileRows,
				BQProject:      bqProject,
				BQDataset:      bqDataset,
				BQConnection:   bqConn,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("lakehouse", rep)
			}
			fmt.Fprintf(app.Stdout, "Lakehouse export complete: %d tables, %d rows across %d compacted Parquet files | BigLake DDL -> %s\n",
				rep.TablesExported, rep.TotalRows, rep.TotalFiles, rep.DDLPath)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVarP(&outURI, "out", "o", "", "Destination warehouse directory or gs://bucket/warehouse")
	f.StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint")
	f.StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	f.StringVar(&partitionCol, "partition-col", "", "Optional Hive partition column (e.g. region or dt)")
	f.IntVar(&targetFileRows, "target-file-rows", 500000, "Target rows per compacted Parquet file")
	f.StringVar(&bqProject, "bq-project", "my-gcp-project", "BigQuery project ID for BigLake DDL")
	f.StringVar(&bqDataset, "bq-dataset", "cloudsql_lakehouse", "BigQuery dataset for BigLake DDL")
	f.StringVar(&bqConn, "bq-connection", "us.biglake_gcs_conn", "BigLake GCS connection resource")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}

func newGCPDoctorCmd(app *App) *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:     "gcp-doctor",
		Aliases: []string{"cloud-doctor"},
		Short:   "Audit Terraform (.tf/.tfstate) & Cloud Run YAML across GCP Cloud SQL, AWS RDS/Aurora & Azure SQL for secrets, CMEK, IAM & VPC traps",
		RunE: func(_ *cobra.Command, _ []string) error {
			rep, err := gcpops.RunDoctor(dir)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("gcp-doctor", rep)
			}
			fmt.Fprintf(app.Stdout, "GCP Cloud SQL Posture Score: %d/100 (%d files audited | CRITICAL=%d HIGH=%d MEDIUM=%d)\n",
				rep.PostureScore, rep.FilesAudited, rep.CriticalCount, rep.HighCount, rep.MediumCount)
			for _, fn := range rep.Findings {
				fmt.Fprintf(app.Stdout, "  [%s] %s (%s): %s\n", fn.Severity, fn.RuleID, fn.File, fn.Message)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "Infrastructure directory containing Terraform and/or Cloud Run YAML")
	return cmd
}

func newGCPScaffoldCmd(app *App) *cobra.Command {
	var opts gcpops.ScaffoldOptions
	cmd := &cobra.Command{
		Use:   "gcp-scaffold",
		Short: "Generate state-leak-free Terraform (Private IP, IAM Auth, CMEK + KMS binding, PITR) & Cloud Run Job manifests for Cloud SQL",
		RunE: func(_ *cobra.Command, _ []string) error {
			res, err := gcpops.GenerateScaffold(opts)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("gcp-scaffold", res)
			}
			fmt.Fprintf(app.Stdout, "Generated %d production GCP IaC files in %s:\n", len(res.Files), res.OutDir)
			for _, f := range res.Files {
				fmt.Fprintf(app.Stdout, "  - %s\n", f)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.ProjectID, "project", "my-gcp-project", "GCP Project ID")
	f.StringVar(&opts.Region, "region", "us-central1", "GCP Region")
	f.StringVar(&opts.InstanceName, "instance", "prod-pg-01", "Cloud SQL instance name")
	f.StringVar(&opts.DatabaseName, "database", "app", "Database name")
	f.StringVar(&opts.GCSBucket, "bucket", "", "GCS staging bucket name")
	f.StringVarP(&opts.OutDir, "out-dir", "o", "./gcp-infra", "Output directory")
	return cmd
}

func newDRDrillCmd(app *App) *cobra.Command {
	var (
		archiveURI  string
		gcsEndpoint string
		rtoSLA      float64
		rpoSLA      float64
		outDir      string
		envName     string
		smokeSQL    []string
	)
	cmd := &cobra.Command{
		Use:   "dr-drill",
		Short: "Automated DR & immutable backup restore verification drill: SHA-256 tamper check, timed RTO/RPO SLA & SOC2 compliance certificate",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			cert, err := drdrill.Run(ctx, drdrill.Options{
				ArchiveURI:   archiveURI,
				GCSEndpoint:  gcsEndpoint,
				RTOSLASec:    rtoSLA,
				RPOSLAMin:    rpoSLA,
				SmokeQueries: smokeSQL,
				OutDir:       outDir,
				Environment:  envName,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("dr-drill", cert)
			}
			fmt.Fprintf(app.Stdout, "DR Drill [%s] %s | Actual RTO=%.3fs (SLA %.1fs) | RPO=%.2fm (SLA %.1fm) | shards=%d rows=%d\n",
				cert.DrillID, cert.Status, cert.ActualRTOSec, cert.RTOSLASec, cert.ActualRPOMin, cert.RPOSLAMin, cert.ShardsVerified, cert.RowsRestored)
			if cert.Status != "PASS" {
				return &ExitError{Code: 1, Err: fmt.Errorf("DR drill FAILED")}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&archiveURI, "archive", "", "Path or gs:// URI to csdp/v1 backup archive")
	f.StringVar(&gcsEndpoint, "gcs-endpoint", "", "Optional custom GCS/S3/Azure endpoint")
	f.StringVar(&gcsEndpoint, "endpoint", "", "Alias for --gcs-endpoint (supports gs://, s3://, az://)")
	f.Float64Var(&rtoSLA, "rto-sla-sec", 300, "Max allowed restore RTO in seconds")
	f.Float64Var(&rpoSLA, "rpo-sla-min", 1440, "Max allowed backup RPO age in minutes")
	f.StringVarP(&outDir, "out-dir", "o", "", "Output directory for compliance certificate JSON + Markdown")
	f.StringVar(&envName, "env", "cloudsql-prod", "Environment label recorded in compliance certificate")
	f.StringSliceVar(&smokeSQL, "smoke-query", nil, "Optional smoke SQL queries executed against restored database")
	_ = cmd.MarkFlagRequired("archive")
	return cmd
}

func newEmbedCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		table        string
		pkCol        string
		textColsRaw  string
		vectorCol    string
		providerName string
		model        string
		apiKey       string
		dims         int
		batchSize    int
		ratePerSec   float64
	)
	cmd := &cobra.Command{
		Use:   "embed",
		Short: "Incremental SHA-256 content-hashed embedding pipeline (Gemini / local-hash -> Cloud SQL pgvector / SQLite) skipping unchanged rows",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			h, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()

			var cols []string
			for _, c := range strings.Split(textColsRaw, ",") {
				if t := strings.TrimSpace(c); t != "" {
					cols = append(cols, t)
				}
			}

			var prov embed.Provider
			if strings.EqualFold(providerName, "gemini") {
				key := apiKey
				if key == "" {
					key = os.Getenv("GEMINI_API_KEY")
				}
				prov = embed.GeminiProvider{APIKey: key, Model: model}
			} else {
				prov = embed.LocalHashProvider{Dims: dims}
			}

			rep, err := embed.Run(ctx, embed.Options{
				DB:         h.DB,
				Engine:     h.Target.Engine,
				Table:      table,
				PKCol:      pkCol,
				TextCols:   cols,
				VectorCol:  vectorCol,
				Provider:   prov,
				BatchSize:  batchSize,
				RatePerSec: ratePerSec,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("embed", rep)
			}
			fmt.Fprintf(app.Stdout, "Embed (%s on %s): scanned=%d embedded=%d skippedUnchanged=%d apiCalls=%d retries=%d dims=%d (%.3fs)\n",
				rep.Provider, rep.Table, rep.RowsScanned, rep.RowsEmbedded, rep.RowsSkippedUnchanged, rep.APICalls, rep.Retries, rep.Dims, rep.DurationSec)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Database URI")
	f.StringVar(&table, "table", "", "Table to embed")
	f.StringVar(&pkCol, "pk", "id", "Primary key column")
	f.StringVar(&textColsRaw, "text-cols", "", "Comma-separated text columns to concatenate and hash")
	f.StringVar(&vectorCol, "vector-col", "embedding", "Destination vector column")
	f.StringVar(&providerName, "provider", "local-hash", "Embedding provider (gemini or local-hash)")
	f.StringVar(&model, "model", "models/text-embedding-004", "Gemini embedding model")
	f.StringVar(&apiKey, "api-key", "", "Gemini API key (defaults to $GEMINI_API_KEY)")
	f.IntVar(&dims, "dims", 64, "Vector dimensions for local-hash provider")
	f.IntVar(&batchSize, "batch-size", 50, "Rows per embedding API batch")
	f.Float64Var(&ratePerSec, "rate", 0, "Optional max batches/sec rate limit")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("table")
	_ = cmd.MarkFlagRequired("text-cols")
	return cmd
}
