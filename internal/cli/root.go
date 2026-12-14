package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/aBITnav/csql-data/internal/version"
	"github.com/spf13/cobra"
)

// ExitError carries a specific POSIX exit code to main().
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// App holds shared CLI flags and I/O streams.
type App struct {
	JSONOutput bool
	AgentMode  bool
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

// EmitJSON writes clean, HTML-unescaped JSON (wrapped in an agent envelope when --agent is set).
func (a *App) EmitJSON(cmdName string, payload any) error {
	var out any = payload
	if a.AgentMode {
		out = map[string]any{
			"ok":      true,
			"command": cmdName,
			"data":    payload,
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if !a.AgentMode {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err := a.Stdout.Write(buf.Bytes())
	return err
}

// NewRootCmd constructs the complete `csql-data` Cobra command tree.
func NewRootCmd(stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	app := &App{Stdin: stdin, Stdout: stdout, Stderr: stderr}

	root := &cobra.Command{
		Use:   "csql-data",
		Short: "Enterprise Cloud SQL Data Engine: Load-Test Seeder, PII Subsetter, AI Vector & MySQL/MSSQL/Oracle -> PostgreSQL Migrator",
		Long: `csql-data is a single-binary multi-cloud Go data engineering & agentic DB toolkit for GCP Cloud SQL, AWS RDS/S3, Azure SQL/Blob, Oracle, Redis/Valkey & NoSQL (43 commands):

  • csql-data pipeline      Declarative YAML/JSON DAG orchestrator (validate|plan|run) w/ --resume & automatic sandbox rollback
  • csql-data ai-fix        Sandbox-verified AI (Gemini) & offline heuristic SQL migration auto-repair loop
  • csql-data cp            Direct streaming multi-cloud copy (s3:// <-> gs:// <-> az://) w/ SHA-256, --mask-pii, --sanitize & --to-parquet
  • csql-data report        Unified Executive Migration Readiness & Compliance Dossier (standalone HTML + JSON)
  • csql-data drift-watch   Continuous dual-write drift monitor w/ Prometheus /metrics, JSON webhook alerts & --auto-repair
  • csql-data ui            Zero-dependency embedded Material/Glass Web Control Console (FK schema, PII heatmap, 1-click rollback)
  • csql-data redis         Redis/Valkey suite (Memorystore, ElastiCache, Azure Cache): load, big-key/PII audit, migrate, archive & SQL cache-warm
  • csql-data nosql         Convert & import MongoDB / AWS DocumentDB / AWS DynamoDB / Firestore JSON -> PG JSONB (+ GIN) or normalized tables
  • csql-data sandbox       Pre-action DB snapshots, token-efficient diffs & one-call rollbacks for AI agents
  • csql-data eval-migration Evaluate up.sql + down.sql for PG lock hazards, SQL assertions & byte-for-byte reversibility
  • csql-data fuzz          Deterministic adversarial boundary-value schema fuzzer (NULLs, UTF-8/CJK/RTL, leap days, INT edges)
  • csql-data serve-a2a     Agent2Agent (A2A) async HTTP task server (/.well-known/agent.json, /a2a, SSE & Prometheus /metrics)
  • csql-data preview       Sub-minute PR preview branching for Cloud SQL & CI (golden hydration + migrations + teardown)
  • csql-data lakehouse     Direct Cloud SQL -> Hive-partitioned Parquet + Apache Iceberg v2 metadata & BigQuery BigLake DDL
  • csql-data gcp-doctor    Audit Terraform (.tf/.tfstate) & Cloud Run YAML for plaintext secrets, CMEK IAM & VPC traps
  • csql-data gcp-scaffold  Generate zero-password-in-state Terraform (IAM Auth, CMEK, PITR) & Cloud Run Job manifests
  • csql-data dr-drill      Automated DR restore verification drill: SHA-256 tamper check, RTO/RPO SLA & SOC2 certificate
  • csql-data embed         Incremental SHA-256 content-hashed Gemini / local-hash embedding pipeline -> pgvector / SQLite
  • csql-data preflight     DMS/PG pre-flight doctor (missing PKs, NUL bytes, zero dates, >30MB rows) + Fix-It SQL
  • csql-data convert       Convert MySQL/SQL Server/Oracle/SQLite schemas, views & routines -> PG / AlloyDB / Spanner PG
  • csql-data assess        Score migration readiness (0..100) with FK alignment, key edge cases & remediation items
  • csql-data migrate-roles Convert MySQL/SQL Server/Oracle users & GRANTs -> PostgreSQL RBAC + Cloud SQL IAM commands
  • csql-data scan-app      Scan app repos (Go/Py/TS/JS/Java) for MySQL/T-SQL/Oracle SQL idioms + PG rewrite diffs
  • csql-data migrate       Full 5-stage live MySQL / SQL Server -> PostgreSQL migration (COPY fast-load, throttle, verify)
  • csql-data sync          Incremental CDC delta sync (watermark + native pgoutput/binlog/hard-DELETE engine)
  • csql-data cutover       Zero-downtime cutover orchestrator: final drain, freeze SQL, sequence sync, deep verify & rollback
  • csql-data impact-sim    Simulate disk/index bloat, WAL MB/s, XID wraparound risk, PITR & Immutable Backup Vault cost
  • csql-data pii-scan      Detect flat & nested JSON/JSONB PII (GDPR/HIPAA/PCI-DSS/SOC2) and emit pii-policy.yaml
  • csql-data subset        Extract an FK-consistent slice w/ flat + JSONB PII anonymization & --sanitize filter
  • csql-data upscale       Profile prod into zero-PII stats.json & upscale 10x..1000x with Zipfian skew & NULL ratios
  • csql-data vector        Clustered pgvector / AlloyDB ScaNN Recall@K + p99 benchmark & zero-downtime CONCURRENTLY DDL
  • csql-data pack          Export ANY engine to an engine-independent multi-TB sharded bundle (local or gs:// GCS)
  • csql-data unpack        Load a portable bundle (local or gs:// GCS) into PG or any engine w/ SHA-256 check & --resume
  • csql-data verify        Verify row counts OR --deep SHA-256 row-hash diffing with optional --repair auto-heal
  • csql-data replay        Translate & shadow-replay captured MySQL/MSSQL query logs against PG with p99 regression stats
  • csql-data dummy         Create realistic randomized multi-table dummy data (ecommerce/fintech/saas/iot or --columns)
  • csql-data seed          Generate FK-ordered synthetic data to hit target --size (GB/TB) & --tps / --rate
  • csql-data load          Sustained OLTP load generator (--profile steady|ramp|burst|soak|contention) w/ p99 latency
  • csql-data export        Streaming parallel export (csv/jsonl/sql/parquet + gzip) to local disk or gs:// GCS
  • csql-data import        High-speed parallel import (csv/jsonl/parquet + gzip) from local disk or gs:// GCS
  • csql-data mcp           Policy-governed, DLP-scrubbed MCP JSON-RPC 2.0 stdio server (23 tools) for AI agents
  • csql-data tools         Detect complementary OSS tools (pgloader, mydumper, gcloud) & emit tuned pgloader configs`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(_ *cobra.Command, _ []string) {
			if app.AgentMode {
				app.JSONOutput = true
			}
		},
	}

	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)

	pf := root.PersistentFlags()
	pf.BoolVar(&app.JSONOutput, "json", false, "Emit structured JSON output")
	pf.BoolVar(&app.AgentMode, "agent", false, "Emit compact single-line JSON envelopes optimized for AI coding agents")

	root.AddCommand(
		newPipelineCmd(app),
		newAIFixCmd(app),
		newCloudCPCmd(app),
		newReportCmd(app),
		newDriftWatchCmd(app),
		newUICmd(app),
		newRedisCmd(app),
		newNoSQLCmd(app),
		newSandboxCmd(app),
		newEvalMigrationCmd(app),
		newFuzzCmd(app),
		newServeA2ACmd(app),
		newPreviewCmd(app),
		newLakehouseCmd(app),
		newGCPDoctorCmd(app),
		newGCPScaffoldCmd(app),
		newDRDrillCmd(app),
		newEmbedCmd(app),
		newPreflightCmd(app),
		newConvertCmd(app),
		newAssessCmd(app),
		newMigrateRolesCmd(app),
		newScanAppCmd(app),
		newMigrateCmd(app),
		newSyncCmd(app),
		newCutoverCmd(app),
		newImpactSimCmd(app),
		newPIIScanCmd(app),
		newSubsetCmd(app),
		newUpscaleCmd(app),
		newVectorCmd(app),
		newPackCmd(app),
		newUnpackCmd(app),
		newVerifyCmd(app),
		newReplayCmd(app),
		newDummyCmd(app),
		newSeedCmd(app),
		newLoadCmd(app),
		newExportCmd(app),
		newImportCmd(app),
		newMCPCmd(app),
		newToolsCmd(app),
		&cobra.Command{
			Use:   "version",
			Short: "Print csql-data version and build metadata",
			Run: func(_ *cobra.Command, _ []string) {
				fmt.Fprintln(app.Stdout, version.String())
			},
		},
	)

	return root
}
