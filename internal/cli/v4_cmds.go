package cli

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/cutover"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/mcp"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/roles"
	"github.com/aBITnav/csql-data/internal/upscale"
	"github.com/aBITnav/csql-data/internal/vector"
	"github.com/spf13/cobra"
)

func newPreflightCmd(app *App) *cobra.Command {
	var (
		sourceURI     string
		ddlFile       string
		engineRaw     string
		targetDialect string
		sampleRows    int
		maxRowBytes   int
		fixOut        string
	)
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "DMS & PostgreSQL migration pre-flight doctor (missing PKs, NUL bytes, zero dates, >30MB rows, wal_level) + Fix-It SQL",
		Example: `  csql-data preflight --source "mysql://root:pass@localhost/shop" --fix-out ./fixit.sql
  csql-data preflight --ddl ./oracle-schema.sql --engine oracle --target-dialect alloydb`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			td, err := convert.ParseTargetDialect(targetDialect)
			if err != nil {
				return err
			}

			opts := preflight.Options{
				SampleRows:    sampleRows,
				MaxRowBytes:   maxRowBytes,
				TargetDialect: td,
			}

			if ddlFile != "" {
				raw, err := os.ReadFile(ddlFile)
				if err != nil {
					return err
				}
				eng, err := conn.ParseEngine(engineRaw)
				if err != nil {
					return err
				}
				ds, err := catalog.ParseDDL(string(raw), eng)
				if err != nil {
					return err
				}
				opts.Engine = eng
				opts.Schema = &ds
			} else if sourceURI != "" {
				h, err := conn.Open(ctx, sourceURI, engineRaw, 4)
				if err != nil {
					return err
				}
				defer h.Close()
				opts.DB = h.DB
				opts.Engine = h.Target.Engine
				opts.Database = h.Target.Database
			} else {
				return fmt.Errorf("specify either --source or --ddl")
			}

			rep, err := preflight.Run(ctx, opts)
			if err != nil {
				return err
			}
			if fixOut != "" {
				if err := os.WriteFile(fixOut, []byte(rep.FixItSQL), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("preflight", rep)
			}
			fmt.Fprintf(app.Stdout, "Pre-Flight Readiness (%s -> %s): %d/100 | tables=%d sampled=%d | blockers=%d warnings=%d | est=%.2fMB (WAL %.2fMB)\n",
				rep.SourceEngine, rep.TargetDialect, rep.ReadinessScore, rep.TablesChecked, rep.RowsSampled,
				rep.Blockers, rep.Warnings, rep.EstimatedSizeMB, rep.EstimatedWALMB)
			for _, iss := range rep.Issues {
				fmt.Fprintf(app.Stdout, "  [%s] %s (%s): %s\n", iss.Severity, iss.Code, iss.Object, iss.Message)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Live source DB URI")
	f.StringVar(&ddlFile, "ddl", "", "Offline SQL DDL file path")
	f.StringVar(&engineRaw, "engine", "", "Source engine (mysql, sqlserver, oracle, postgres, sqlite)")
	f.StringVar(&targetDialect, "target-dialect", "postgres", "Target dialect (postgres, alloydb, spanner-pg)")
	f.IntVar(&sampleRows, "sample-rows", 1000, "Max rows sampled per table for live data anomaly detection")
	f.IntVar(&maxRowBytes, "max-row-bytes", 30*1024*1024, "Row/BLOB size warning threshold in bytes (default 30MB)")
	f.StringVar(&fixOut, "fix-out", "", "Optional output path for auto-generated Fix-It SQL")
	return cmd
}

func newMigrateRolesCmd(app *App) *cobra.Command {
	var (
		grantsFile   string
		sourceEngine string
		targetSchema string
		instance     string
		iamDomain    string
		outSQL       string
	)
	cmd := &cobra.Command{
		Use:   "migrate-roles",
		Short: "Convert MySQL/SQL Server/Oracle users, roles & GRANTs to PostgreSQL RBAC SQL + Cloud SQL IAM bindings",
		Example: `  csql-data migrate-roles --grants ./mysql-grants.sql --source-engine mysql --iam-domain my-proj.iam --instance prod-pg`,
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(grantsFile)
			if err != nil {
				return err
			}
			eng, err := conn.ParseEngine(sourceEngine)
			if err != nil {
				return err
			}
			res := roles.ConvertGrants(string(raw), roles.Options{
				SourceEngine:     eng,
				TargetSchema:     targetSchema,
				CloudSQLInstance: instance,
				IAMDomain:        iamDomain,
			})
			if outSQL != "" {
				if err := os.WriteFile(outSQL, []byte(res.SQL), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("migrate-roles", res)
			}
			fmt.Fprintf(app.Stdout, "Converted %d grants for %d user(s) (%d security findings, %d IAM commands)\n",
				res.GrantsConverted, len(res.UsersDetected), len(res.SecurityFindings), len(res.IAMCommands))
			if outSQL == "" {
				fmt.Fprintln(app.Stdout, res.SQL)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&grantsFile, "grants", "", "Path to source SHOW GRANTS / T-SQL / Oracle grants SQL file")
	f.StringVar(&sourceEngine, "source-engine", "mysql", "Source engine (mysql, sqlserver, oracle)")
	f.StringVar(&targetSchema, "target-schema", "public", "Target PostgreSQL schema")
	f.StringVar(&instance, "instance", "", "Cloud SQL instance name for gcloud IAM user creation commands")
	f.StringVar(&iamDomain, "iam-domain", "", "Optional Cloud SQL IAM domain (e.g. my-project.iam)")
	f.StringVarP(&outSQL, "out", "o", "", "Optional path to write generated PostgreSQL RBAC SQL")
	_ = cmd.MarkFlagRequired("grants")
	return cmd
}

func newCutoverCmd(app *App) *cobra.Command {
	var (
		sourceURI    string
		targetURI    string
		watermarkCol string
		stateFile    string
		outDir       string
		dryRun       bool
		verifyDeep   bool
		repair       bool
	)
	cmd := &cobra.Command{
		Use:   "cutover",
		Short: "Zero-downtime cutover orchestrator: final CDC drain, source freeze SQL, PG sequence sync, deep SHA-256 verify & rollback plan",
		Example: `  csql-data cutover --source "mysql://..." --target "postgres://..." --watermark updated_at --out ./cutover-bundle`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			sh, err := conn.Open(ctx, sourceURI, "", 4)
			if err != nil {
				return err
			}
			defer sh.Close()
			th, err := conn.Open(ctx, targetURI, "", 4)
			if err != nil {
				return err
			}
			defer th.Close()

			rep, err := cutover.Run(ctx, cutover.Options{
				SourceDB:      sh.DB,
				SourceEngine:  sh.Target.Engine,
				SourceName:    sh.Target.Database,
				TargetDB:      th.DB,
				TargetEngine:  th.Target.Engine,
				TargetName:    th.Target.Database,
				WatermarkCol:  watermarkCol,
				StateFile:     stateFile,
				OutDir:        outDir,
				DryRun:        dryRun,
				VerifyDeep:    verifyDeep,
				RepairOnDrift: repair,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("cutover", rep)
			}
			fmt.Fprintf(app.Stdout, "Cutover ready=%v (dryRun=%v) | drained=%d rows | sequences=%d | verified=%v\n",
				rep.ReadyForTraffic, rep.DryRun, rep.FinalDeltaRows, rep.SequencesSynced, rep.VerifyMatched)
			for _, st := range rep.Steps {
				fmt.Fprintf(app.Stdout, "  [%s] %s: %s (%.3fs)\n", st.Status, st.Name, st.Detail, st.DurationSec)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&targetURI, "target", "", "Target database URI")
	f.StringVar(&watermarkCol, "watermark", "updated_at", "Watermark column for final CDC drain")
	f.StringVar(&stateFile, "state-file", ".csql-data-cdc.json", "CDC watermark state file")
	f.StringVarP(&outDir, "out", "o", "", "Output directory for freeze SQL, sequence sync SQL & rollback plan")
	f.BoolVar(&dryRun, "dry-run", false, "Generate cutover & rollback plans without modifying target")
	f.BoolVar(&verifyDeep, "verify-deep", true, "Run deep SHA-256 verification before sign-off")
	f.BoolVar(&repair, "repair", false, "Auto-heal any drifted rows detected during final verification")
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func newScanAppCmd(app *App) *cobra.Command {
	var (
		dir       string
		emitPatch bool
		patchOut  string
	)
	cmd := &cobra.Command{
		Use:   "scan-app",
		Short: "Scan an application repository for MySQL/SQL Server/Oracle SQL dialect idioms and emit PostgreSQL rewrite patches",
		Example: `  csql-data scan-app --dir ./my-backend --emit-patch --patch-out ./pg-fixes.diff`,
		RunE: func(_ *cobra.Command, _ []string) error {
			rep, err := appscan.ScanDir(dir, emitPatch || patchOut != "")
			if err != nil {
				return err
			}
			if patchOut != "" && rep.SuggestedPatch != "" {
				if err := os.WriteFile(patchOut, []byte(rep.SuggestedPatch), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("scan-app", rep)
			}
			fmt.Fprintf(app.Stdout, "Scanned %d file(s) in %s: %d finding(s) (HIGH=%d MEDIUM=%d)\n",
				rep.FilesScanned, rep.RootDir, rep.FindingsCount, rep.HighCount, rep.MediumCount)
			for _, fn := range rep.Findings {
				fmt.Fprintf(app.Stdout, "  [%s] %s:%d (%s) %s\n", fn.Severity, fn.File, fn.Line, fn.RuleID, fn.Suggestion)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&dir, "dir", ".", "Application source repository root directory")
	f.BoolVar(&emitPatch, "emit-patch", false, "Include unified diff patch preview in output")
	f.StringVar(&patchOut, "patch-out", "", "Optional path to write suggested PostgreSQL rewrite diff")
	return cmd
}

func newPIIScanCmd(app *App) *cobra.Command {
	var (
		sourceURI  string
		engineRaw  string
		sampleRows int
		policyOut  string
	)
	cmd := &cobra.Command{
		Use:   "pii-scan",
		Short: "Scan flat columns AND nested JSON/JSONB payloads for PII/PCI/HIPAA fields and emit pii-policy.yaml",
		Example: `  csql-data pii-scan --source sqlite://prod.db --policy-out ./pii-policy.yaml`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			h, err := conn.Open(ctx, sourceURI, engineRaw, 4)
			if err != nil {
				return err
			}
			defer h.Close()

			rep, err := pii.Scan(ctx, pii.ScanOptions{
				DB:         h.DB,
				Engine:     h.Target.Engine,
				Database:   h.Target.Database,
				SampleRows: sampleRows,
			})
			if err != nil {
				return err
			}
			if policyOut != "" {
				if err := os.WriteFile(policyOut, []byte(rep.PolicyYAML), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("pii-scan", rep)
			}
			fmt.Fprintf(app.Stdout, "PII Scan complete: %d table(s), %d row(s) sampled -> %d finding(s) (%d inside JSON/JSONB)\n",
				rep.TablesScanned, rep.RowsSampled, rep.FindingsCount, rep.JSONBFindings)
			for _, fn := range rep.Findings {
				loc := fn.Table + "." + fn.Column
				if fn.JSONPath != "" {
					loc += " " + fn.JSONPath
				}
				fmt.Fprintf(app.Stdout, "  - %-36s %-14s %v\n", loc, fn.Category, fn.ComplianceTags)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source database URI")
	f.StringVar(&engineRaw, "engine", "", "Optional source engine hint")
	f.IntVar(&sampleRows, "sample-rows", 500, "Rows sampled per table")
	f.StringVar(&policyOut, "policy-out", "", "Optional output path for generated pii-policy.yaml")
	_ = cmd.MarkFlagRequired("source")
	return cmd
}

func newUpscaleCmd(app *App) *cobra.Command {
	var (
		sourceURI   string
		targetURI   string
		profilePath string
		scale       float64
		sampleRows  int
		seed        int64
	)
	cmd := &cobra.Command{
		Use:   "upscale",
		Short: "Profile production into a zero-PII statistical manifest and upscale 10x..1000x with realistic Zipfian skew & NULL ratios",
		Example: `  csql-data upscale --source sqlite://prod.db --profile ./stats.json
  csql-data upscale --profile ./stats.json --target sqlite://loadtest.db --scale 50`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			var prof upscale.Profile
			if sourceURI != "" {
				sh, err := conn.Open(ctx, sourceURI, "", 4)
				if err != nil {
					return err
				}
				defer sh.Close()
				prof, err = upscale.ProfileDatabase(ctx, sh.DB, sh.Target.Engine, sh.Target.Database, sampleRows)
				if err != nil {
					return err
				}
				if profilePath != "" {
					if err := upscale.SaveProfile(profilePath, prof); err != nil {
						return err
					}
				}
				if targetURI == "" {
					if app.JSONOutput {
						return app.EmitJSON("upscale-profile", prof)
					}
					fmt.Fprintf(app.Stdout, "Saved zero-PII statistical profile for %d table(s) -> %s\n", len(prof.Tables), profilePath)
					return nil
				}
			} else if profilePath != "" {
				var err error
				prof, err = upscale.LoadProfile(profilePath)
				if err != nil {
					return err
				}
			} else {
				return fmt.Errorf("specify --source and/or --profile")
			}

			th, err := conn.Open(ctx, targetURI, "", 4)
			if err != nil {
				return err
			}
			defer th.Close()

			rep, err := upscale.Generate(ctx, upscale.GenerateOptions{
				TargetDB:    th.DB,
				TargetEng:   th.Target.Engine,
				Profile:     prof,
				ScaleFactor: scale,
				Seed:        seed,
			})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.EmitJSON("upscale", rep)
			}
			fmt.Fprintf(app.Stdout, "Upscaled %.1fx: generated %d FK-consistent skewed rows in %.2fs\n",
				rep.ScaleFactor, rep.TotalRows, rep.DurationSec)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sourceURI, "source", "", "Source DB URI to profile (zero PII stored)")
	f.StringVar(&targetURI, "target", "", "Target DB URI to populate with upscaled synthetic rows")
	f.StringVar(&profilePath, "profile", "", "Path to save or load zero-PII stats.json profile")
	f.Float64Var(&scale, "scale", 10, "Scale multiplier (e.g. 10 for 10x source rows)")
	f.IntVar(&sampleRows, "sample-rows", 5000, "Max rows sampled per table when profiling")
	f.Int64Var(&seed, "seed", 42, "Deterministic random seed")
	return cmd
}

func newVectorCmd(app *App) *cobra.Command {
	var (
		dims      int
		rows      int
		clusters  int
		queries   int
		topK      int
		indexType string
		tableName string
		ddlOut    string
	)
	cmd := &cobra.Command{
		Use:   "vector",
		Short: "Clustered pgvector / AlloyDB ScaNN Recall@K + p99 latency benchmark & zero-downtime CONCURRENTLY vector DDL generator",
		Example: `  csql-data vector --dims 768 --rows 5000 --index-type hnsw --ddl-out ./vector_index.sql
  csql-data vector --dims 1536 --rows 2000 --index-type scann --json`,
		RunE: func(_ *cobra.Command, _ []string) error {
			rep := vector.RunBenchmark(vector.Options{
				Dims:      dims,
				Rows:      rows,
				Clusters:  clusters,
				Queries:   queries,
				TopK:      topK,
				IndexType: indexType,
				TableName: tableName,
			})
			if ddlOut != "" {
				if err := os.WriteFile(ddlOut, []byte(rep.ZeroDowntimeDDL), 0o644); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.EmitJSON("vector", rep)
			}
			fmt.Fprintf(app.Stdout, "Vector Benchmark (%s, %dd, %d rows): Recall@%d=%.3f | exact p99=%.2fms vs approx p99=%.2fms (%.2fx) | rec maintenance_work_mem=%dMB\n",
				rep.IndexType, rep.Dims, rep.Rows, rep.TopK, rep.RecallAtK, rep.ExactP99Ms, rep.ApproxP99Ms, rep.SpeedupFactor, rep.RecommendedWorkMemMB)
			return nil
		},
	}
	f := cmd.Flags()
	f.IntVar(&dims, "dims", 768, "Embedding vector dimensionality (e.g. 128, 768, 1536, 3072)")
	f.IntVar(&rows, "rows", 2000, "Synthetic clustered corpus size")
	f.IntVar(&clusters, "clusters", 0, "Semantic cluster count (0 = auto sqrt(rows))")
	f.IntVar(&queries, "queries", 25, "Number of top-K benchmark queries")
	f.IntVar(&topK, "top-k", 10, "K for Recall@K")
	f.StringVar(&indexType, "index-type", "hnsw", "Vector index type (hnsw, ivfflat, scann)")
	f.StringVar(&tableName, "table", "embeddings", "Target table name for generated zero-downtime DDL")
	f.StringVar(&ddlOut, "ddl-out", "", "Optional output path for zero-downtime vector DDL")
	return cmd
}

func newImpactSimCmd(app *App) *cobra.Command {
	var (
		rows               int64
		avgRowBytes        int
		indexes            int
		mode               string
		durationMinutes    float64
		pitrDays           int
		immutableVaultDays int
		churnPct           float64
	)
	cmd := &cobra.Command{
		Use:   "impact-sim",
		Short: "Simulate PostgreSQL/Cloud SQL disk footprint, WAL MB/s, XID wraparound risk, PITR archive & Immutable Backup Vault cost",
		Example: `  csql-data impact-sim --rows 500000000 --avg-row-bytes 512 --indexes 4 --mode copy_logged --pitr-days 7 --vault-days 30`,
		RunE: func(_ *cobra.Command, _ []string) error {
			rep := impact.Simulate(impact.Input{
				Rows:               rows,
				AvgRowBytes:        avgRowBytes,
				IndexCount:         indexes,
				BulkLoadMode:       mode,
				DurationMinutes:    durationMinutes,
				PITRRetentionDays:  pitrDays,
				ImmutableVaultDays: immutableVaultDays,
				UpdateChurnPercent: churnPct,
			})
			if app.JSONOutput {
				return app.EmitJSON("impact-sim", rep)
			}
			fmt.Fprintf(app.Stdout, "Cloud SQL Impact Simulation (%d rows, mode=%s):\n", rows, mode)
			fmt.Fprintf(app.Stdout, "  Disk Footprint:   %.2f GB (heap %.2f GB + indexes %.2f GB) -> Recommend %d GB SSD ($%.2f/mo)\n",
				rep.TotalDiskFootprintGB, rep.HeapWithOverheadGB, rep.IndexFootprintGB, rep.RecommendedDiskSizeGB, rep.EstMonthlyStorageCostUSD)
			fmt.Fprintf(app.Stdout, "  WAL & Protection: %.2f GB WAL (%.1f MB/s) | PITR %.2f GB | Immutable Vault %.2f GB ($%.2f/mo)\n",
				rep.WALGeneratedGB, rep.SustainedWALMBPerSec, rep.PITRArchiveGB, rep.ImmutableVaultGB, rep.EstMonthlyBackupCostUSD)
			fmt.Fprintf(app.Stdout, "  Risk Profile:     XID Wraparound=%s | Autovacuum Pressure=%s\n", rep.XIDWraparoundRisk, rep.AutovacuumPressure)
			for _, w := range rep.Warnings {
				fmt.Fprintf(app.Stdout, "  [WARN] %s\n", w)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.Int64Var(&rows, "rows", 100_000_000, "Total rows to bulk load or migrate")
	f.IntVar(&avgRowBytes, "avg-row-bytes", 256, "Average logical payload bytes per row")
	f.IntVar(&indexes, "indexes", 3, "Number of secondary indexes")
	f.StringVar(&mode, "mode", "copy_logged", "Bulk load mode (copy_logged, copy_unlogged, row_by_row)")
	f.Float64Var(&durationMinutes, "duration-min", 60, "Target load window in minutes")
	f.IntVar(&pitrDays, "pitr-days", 7, "Cloud SQL PITR WAL retention days")
	f.IntVar(&immutableVaultDays, "vault-days", 30, "Immutable Backup Vault retention days")
	f.Float64Var(&churnPct, "churn-pct", 5.0, "Estimated daily UPDATE/DELETE churn percentage")
	return cmd
}

func newMCPCmd(app *App) *cobra.Command {
	var (
		allowWrites bool
		policyPath  string
		auditLog    string
	)
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Start a policy-governed, DLP-scrubbed Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (14 tools) for AI agents",
		Example: `  csql-data mcp
  csql-data mcp --policy ./mcp-policy.json --audit-log ./mcp-audit.jsonl`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			pol := mcp.DefaultPolicy()
			if policyPath != "" {
				var err error
				pol, err = mcp.LoadPolicy(policyPath)
				if err != nil {
					return err
				}
			}
			if allowWrites {
				pol.AllowWrites = true
			}

			var auditFile *os.File
			if auditLog != "" {
				var err error
				auditFile, err = os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return err
				}
				defer auditFile.Close()
			}

			srv := &mcp.Server{
				AllowWrites: pol.AllowWrites,
				Policy:      pol,
				AuditOut:    auditFile,
				In:          app.Stdin,
				Out:         app.Stdout,
			}
			return srv.Serve(ctx)
		},
	}
	cmd.Flags().BoolVar(&allowWrites, "allow-writes", false, "Allow write-capable tools such as verify_deep --repair or sandbox_restore (default read-safe)")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Path to MCP Policy JSON (allowedSources, deniedTables, enforcedTenantId, dlpScrubResponses)")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Path to append Cloud Logging JSON audit events for every MCP tool call")
	return cmd
}
