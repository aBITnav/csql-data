package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aBITnav/csql-data/internal/aifix"
	"github.com/aBITnav/csql-data/internal/cloudcp"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/dossier"
	"github.com/aBITnav/csql-data/internal/drift"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/pipeline"
	"github.com/aBITnav/csql-data/internal/webui"
	"github.com/spf13/cobra"
)

func newPipelineCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "pipeline",
		Short: "Declarative YAML/JSON DAG migration orchestrator (validate | plan | run) with durable --resume and automatic sandbox rollback",
	}

	var specFile string
	validateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate pipeline YAML/JSON syntax, actions, and DAG acyclicity",
		RunE: func(_ *cobra.Command, _ []string) error {
			spec, err := pipeline.LoadSpecFile(specFile)
			if err != nil {
				return err
			}
			plan, _, err := pipeline.BuildPlan(spec)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("pipeline.validate", plan)
			}
			fmt.Fprintf(app.Stdout, "Pipeline %q is valid (%d steps in DAG).\n", plan.Name, len(plan.Steps))
			return nil
		},
	}
	validateCmd.Flags().StringVarP(&specFile, "file", "f", "pipeline.yaml", "Path to pipeline YAML or JSON spec")

	var planFile string
	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Resolve and display topological execution order without mutating anything",
		RunE: func(_ *cobra.Command, _ []string) error {
			spec, err := pipeline.LoadSpecFile(planFile)
			if err != nil {
				return err
			}
			plan, _, err := pipeline.BuildPlan(spec)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("pipeline.plan", plan)
			}
			fmt.Fprintf(app.Stdout, "Execution Plan for %q (%d steps):\n", plan.Name, len(plan.Steps))
			for _, s := range plan.Steps {
				fmt.Fprintf(app.Stdout, "  %d. %-20s [%s] needs=%v\n", s.Order, s.ID, s.Action, s.Needs)
			}
			return nil
		},
	}
	planCmd.Flags().StringVarP(&planFile, "file", "f", "pipeline.yaml", "Path to pipeline YAML or JSON spec")

	var (
		runFile        string
		checkpointFile string
		resume         bool
		dryRun         bool
	)
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Execute a declarative pipeline DAG with durable checkpointing and automatic sandbox rollback on failure",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			spec, err := pipeline.LoadSpecFile(runFile)
			if err != nil {
				return err
			}
			rep, err := pipeline.Run(ctx, spec, pipeline.RunOptions{
				CheckpointFile: checkpointFile,
				Resume:         resume,
				DryRun:         dryRun,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("pipeline.run", rep)
			}
			fmt.Fprintln(app.Stdout, rep.MarkdownSummary)
			if rep.Status == "FAILED" {
				return &ExitError{Code: 1, Err: fmt.Errorf("pipeline %q failed (%d failed steps, rollbackTriggered=%v)", rep.Name, rep.StepsFailed, rep.RollbackTriggered)}
			}
			return nil
		},
	}
	rf := runCmd.Flags()
	rf.StringVarP(&runFile, "file", "f", "pipeline.yaml", "Path to pipeline YAML or JSON spec")
	rf.StringVar(&checkpointFile, "checkpoint", ".csql-pipeline.ckpt.json", "Checkpoint file for durable --resume")
	rf.BoolVar(&resume, "resume", false, "Skip steps already completed in --checkpoint")
	rf.BoolVar(&dryRun, "dry-run", false, "Resolve and display steps without executing")

	root.AddCommand(validateCmd, planCmd, runCmd)
	return root
}

func newAIFixCmd(app *App) *cobra.Command {
	var (
		sourceURI   string
		upFile      string
		downFile    string
		writeUp     string
		writeDown   string
		provider    string
		model       string
		apiKey      string
		endpoint    string
		maxAttempts int
		failOnLocks bool
	)
	cmd := &cobra.Command{
		Use:   "ai-fix",
		Short: "Sandbox-verified AI & heuristic SQL migration auto-repair loop (only accepts fixes proven by eval-migration)",
		Example: `  csql-data ai-fix --source sqlite://sandbox.db --up up.sql --down down.sql --provider heuristic
  csql-data ai-fix --source postgres://localhost/sb --up up.sql --down down.sql --provider gemini --write-up up.fixed.sql`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			upSQL, err := evalmig.LoadSQLFile(upFile)
			if err != nil {
				return err
			}
			var downSQL string
			if downFile != "" {
				downSQL, err = evalmig.LoadSQLFile(downFile)
				if err != nil {
					return err
				}
			}

			h, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer h.Close()

			var fixer aifix.Fixer = aifix.HeuristicFixer{}
			if strings.EqualFold(provider, "gemini") {
				fixer = &aifix.GeminiFixer{
					APIKey:   apiKey,
					Model:    model,
					Endpoint: endpoint,
				}
			}

			rep, err := aifix.Run(ctx, aifix.Options{
				DB:          h.DB,
				Engine:      h.Target.Engine,
				Database:    h.Target.Database,
				UpSQL:       upSQL,
				DownSQL:     downSQL,
				FailOnLocks: failOnLocks,
				MaxAttempts: maxAttempts,
				Fixer:       fixer,
			})
			if err != nil {
				return err
			}

			if writeUp != "" && rep.Verified {
				if err := os.WriteFile(writeUp, []byte(rep.FinalUpSQL), 0o644); err != nil {
					return err
				}
			}
			if writeDown != "" && rep.Verified && rep.FinalDownSQL != "" {
				if err := os.WriteFile(writeDown, []byte(rep.FinalDownSQL), 0o644); err != nil {
					return err
				}
			}

			if app.JSONOutput {
				return app.EmitJSON("ai-fix", rep)
			}
			fmt.Fprintf(app.Stdout, "AI-Fix (%s): verified=%v | attempts=%d | reversible=%v (%.3fs)\n",
				rep.Provider, rep.Verified, rep.AttemptsUsed, rep.FinalEval.Reversible, rep.DurationSec)
			if !rep.Verified {
				return &ExitError{Code: 1, Err: fmt.Errorf("migration could not be verified after %d attempts", rep.AttemptsUsed)}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Sandbox database URI")
	f.StringVar(&upFile, "up", "", "Path to up.sql migration script")
	f.StringVar(&downFile, "down", "", "Optional path to down.sql rollback script")
	f.StringVar(&writeUp, "write-up", "", "Write verified repaired up.sql to this path")
	f.StringVar(&writeDown, "write-down", "", "Write verified repaired down.sql to this path")
	f.StringVar(&provider, "provider", "heuristic", "Repair provider: heuristic (offline deterministic) or gemini")
	f.StringVar(&model, "model", "gemini-2.5-flash", "Gemini model name when --provider gemini")
	f.StringVar(&apiKey, "api-key", "", "Gemini API key (defaults to $GEMINI_API_KEY)")
	f.StringVar(&endpoint, "endpoint", "", "Optional custom Gemini API base URL")
	f.IntVar(&maxAttempts, "max-attempts", 3, "Maximum repair iterations")
	f.BoolVar(&failOnLocks, "fail-on-locks", true, "Treat PostgreSQL BLOCKER lock hazards as failures")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("up")
	return cmd
}

func newCloudCPCmd(app *App) *cobra.Command {
	var opts cloudcp.Options
	cmd := &cobra.Command{
		Use:   "cp",
		Short: "Direct streaming multi-cloud object copy (s3:// <-> gs:// <-> az:// <-> local) with SHA-256, --mask-pii, --sanitize & --to-parquet",
		Example: `  csql-data cp --from s3://aws-exports/prod --to gs://gcp-staging/prod --mask-pii --sanitize
  csql-data cp --from ./exports --to az://acct/container/lake --to-parquet`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			rep, err := cloudcp.Copy(ctx, opts)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("cp", rep)
			}
			fmt.Fprintf(app.Stdout, "Cloud CP complete: %d object(s), %d -> %d bytes | piiMasked=%d sanitized=%d parquet=%d verified=%v (%.3fs)\n",
				rep.ObjectsCopied, rep.TotalBytesRead, rep.TotalBytesWritten, rep.TotalPIIMasked, rep.TotalSanitized, rep.ParquetConverted, rep.Verified, rep.DurationSec)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.FromURI, "from", "", "Source path or cloud URI (local, gs://, s3://, az://)")
	f.StringVar(&opts.ToURI, "to", "", "Destination path or cloud URI (local, gs://, s3://, az://)")
	f.StringVar(&opts.FromEndpoint, "from-endpoint", "", "Optional custom source cloud endpoint")
	f.StringVar(&opts.ToEndpoint, "to-endpoint", "", "Optional custom destination cloud endpoint")
	f.StringVar(&opts.Prefix, "prefix", "", "Optional relative prefix filter inside source")
	f.BoolVar(&opts.MaskPII, "mask-pii", false, "Deterministically mask PII in JSON/JSONL/CSV streams in transit")
	f.BoolVar(&opts.Sanitize, "sanitize", false, "Strip NUL bytes, invalid UTF-8, and MySQL zero dates in transit")
	f.BoolVar(&opts.ToParquet, "to-parquet", false, "Convert .jsonl / .jsonl.gz objects to typed Apache Parquet on the fly")
	f.StringVar(&opts.Salt, "salt", "", "Optional deterministic pseudonymization salt")
	f.IntVar(&opts.Concurrency, "concurrency", 4, "Concurrent copy workers")
	_ = cmd.MarkFlagRequired("from")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

func newReportCmd(app *App) *cobra.Command {
	var (
		opts        dossier.Options
		rows        int64
		avgRowBytes int
		indexes     int
	)
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Generate a unified Executive Migration Readiness & Compliance Dossier (HTML + JSON) combining preflight, assess, scan-app, pii-scan, cloud-doctor & impact-sim",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if rows > 0 {
				opts.ImpactInput = &impact.Input{
					Rows:               rows,
					AvgRowBytes:        avgRowBytes,
					IndexCount:         indexes,
					BulkLoadMode:       "copy_logged",
					DurationMinutes:    60,
					PITRRetentionDays:  7,
					ImmutableVaultDays: 30,
				}
			}

			d, err := dossier.Generate(ctx, opts)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("report", d)
			}
			fmt.Fprintf(app.Stdout, "Migration Dossier: %q | Score=%d/100 (%s) | Blockers=%d Warnings=%d | Sections=%v\n",
				d.Title, d.ExecutiveScore, d.Grade, d.TotalBlockers, d.TotalWarnings, d.SectionsIncluded)
			if d.HTMLPath != "" {
				fmt.Fprintf(app.Stdout, "  HTML: %s\n  JSON: %s\n", d.HTMLPath, d.JSONPath)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Title, "title", "Cloud SQL Migration Readiness & Compliance Dossier", "Report title")
	f.StringVar(&opts.SourceURI, "source", "", "Optional live source database URI")
	f.StringVar(&opts.EngineHint, "engine", "", "Optional source engine hint")
	f.StringVar(&opts.AppDir, "app-dir", "", "Optional application repository directory to scan for SQL dialect idioms")
	f.StringVar(&opts.InfraDir, "infra-dir", "", "Optional Terraform / Cloud Run YAML directory for multi-cloud posture audit")
	f.StringVar(&opts.TargetDialect, "dialect", "postgres", "Target dialect (postgres, alloydb, spanner-pg)")
	f.IntVar(&opts.SampleRows, "sample-rows", 500, "Max rows sampled per table")
	f.StringVarP(&opts.OutDir, "out-dir", "o", "./migration-dossier", "Output directory for migration-dossier.html & migration-dossier.json")
	f.Int64Var(&rows, "rows", 50_000_000, "Projected row count for WAL/Bloat/Cost impact simulation")
	f.IntVar(&avgRowBytes, "avg-row-bytes", 512, "Average row bytes for impact simulation")
	f.IntVar(&indexes, "indexes", 4, "Secondary index count for impact simulation")
	return cmd
}

func newDriftWatchCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		targetURI    string
		pollInterval time.Duration
		maxCycles    int
		autoRepair   bool
		webhookURL   string
		metricsAddr  string
	)
	cmd := &cobra.Command{
		Use:   "drift-watch",
		Short: "Continuous dual-write drift monitor with Prometheus /metrics, JSON webhook alerts & optional --auto-repair",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			srcH, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer srcH.Close()
			tgtH, err := conn.Open(ctx, targetURI, "", 4)
			if err != nil {
				return err
			}
			defer tgtH.Close()

			watcher, err := drift.NewWatcher(ctx, drift.Options{
				SourceDB:     srcH.DB,
				SourceEng:    srcH.Target.Engine,
				SourceName:   srcH.Target.Database,
				TargetDB:     tgtH.DB,
				TargetEng:    tgtH.Target.Engine,
				ConvertOpts:  convert.DefaultOptions(),
				PollInterval: pollInterval,
				MaxCycles:    maxCycles,
				AutoRepair:   autoRepair,
				WebhookURL:   webhookURL,
			})
			if err != nil {
				return err
			}

			var httpSrv *http.Server
			if metricsAddr != "" {
				httpSrv = &http.Server{Addr: metricsAddr, Handler: watcher.Handler(), ReadHeaderTimeout: 10 * time.Second}
				go func() { _ = httpSrv.ListenAndServe() }()
				defer func() {
					shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = httpSrv.Shutdown(shCtx)
				}()
			}

			sum, err := watcher.Run(ctx)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("drift-watch", sum)
			}
			fmt.Fprintf(app.Stdout, "Drift Watch complete: %d cycle(s) | driftCycles=%d alertsSent=%d rowsHealed=%d lastMatched=%v (%.3fs)\n",
				sum.CyclesCompleted, sum.CyclesWithDrift, sum.TotalAlertsSent, sum.TotalRowsHealed, sum.LastAllMatched, sum.DurationSec)
			if !sum.LastAllMatched {
				return &ExitError{Code: 1, Err: fmt.Errorf("drift detected on final cycle")}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&targetURI, "target", "", "Target database URI")
	f.DurationVar(&pollInterval, "poll", 5*time.Second, "Polling interval between SHA-256 drift checks")
	f.IntVar(&maxCycles, "max-cycles", 0, "Stop after N cycles (0 = run continuously until SIGINT)")
	f.BoolVar(&autoRepair, "auto-repair", false, "Automatically upsert missing/mismatched rows from source -> target")
	f.StringVar(&webhookURL, "webhook", "", "Optional webhook URL to POST JSON alerts on drift")
	f.StringVar(&metricsAddr, "metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics & /status (e.g. 127.0.0.1:9095)")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newUICmd(app *App) *cobra.Command {
	var (
		addr string
		opts webui.Options
	)
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Launch zero-dependency embedded Material/Glass Web Control Console (FK schema explorer, PII heatmap, WAL simulator & 1-click Sandbox Rollback)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			srv := webui.NewServer(opts)
			httpSrv := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shCtx)
			}()
			fmt.Fprintf(app.Stdout, "csql-data Web Console listening on http://%s\n", addr)
			err := httpSrv.ListenAndServe()
			if err != nil && err != http.ErrServerClosed {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&addr, "addr", "127.0.0.1:8080", "Listen address for embedded Web UI")
	f.StringVar(&opts.DefaultSourceURI, "source", "", "Optional default database URI pre-filled in the UI")
	f.StringVar(&opts.DefaultStoreDir, "store-dir", ".csql-sandboxes", "Default sandbox snapshot directory")
	f.StringVar(&opts.DefaultInfraDir, "infra-dir", ".", "Default Terraform/YAML directory for Cloud Doctor")
	return cmd
}
