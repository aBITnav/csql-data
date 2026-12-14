// Package adk provides a native Google Agent Development Kit (ADK-Go) `tool.Toolset`
// and pre-wired `llmagent` factory for csql-data so developers can import csql-data directly
// into Go ADK agents without spawning CLI subprocesses.
package adk

import (
	"fmt"

	"github.com/aBITnav/csql-data/pkg/csqldata"
	"google.golang.org/adk/agent"
	"google.golang.org/adk/agent/llmagent"
	"google.golang.org/adk/model"
	"google.golang.org/adk/tool"
	"google.golang.org/adk/tool/functiontool"
)

// Config configures a Google ADK-Go csql-data Toolset.
type Config struct {
	// Name overrides the default toolset name ("csql_data_toolset").
	Name string
	// Client is the underlying in-process csqldata.Client (if nil, uses DefaultPolicy()).
	Client *csqldata.Client
	// RequireConfirmationForWrites sets ADK Human-in-the-Loop (HITL) RequireConfirmation=true
	// on write-capable tools (`sandbox_restore`, `eval_migration`, `fuzz_schema`, `subset_masked`).
	RequireConfirmationForWrites bool
}

// Toolset implements the official `google.golang.org/adk/tool.Toolset` interface,
// dynamically filtering read-only vs write-capable tools based on Policy and ADK session state.
type Toolset struct {
	name          string
	client        *csqldata.Client
	readOnlyTools []tool.Tool
	writeTools    []tool.Tool
}

// Ensure *Toolset implements google.golang.org/adk/tool.Toolset at compile time.
var _ tool.Toolset = (*Toolset)(nil)

// NewToolset constructs a native Google ADK-Go Toolset backed by an in-process csqldata.Client
// (zero CLI subprocesses, full Confused-Deputy policy enforcement & inline DLP scrubbing).
func NewToolset(cfg Config) (*Toolset, error) {
	name := cfg.Name
	if name == "" {
		name = "csql_data_toolset"
	}
	client := cfg.Client
	if client == nil {
		client = csqldata.New(csqldata.Config{Policy: csqldata.DefaultPolicy()})
	}

	readTools, err := buildReadOnlyTools(client)
	if err != nil {
		return nil, err
	}
	writeTools, err := buildWriteTools(client, cfg.RequireConfirmationForWrites)
	if err != nil {
		return nil, err
	}

	return &Toolset{
		name:          name,
		client:        client,
		readOnlyTools: readTools,
		writeTools:    writeTools,
	}, nil
}

// Name returns the ADK toolset identifier.
func (t *Toolset) Name() string { return t.name }

// Tools returns the dynamically authorized set of ADK tools for the current invocation.
// By default (or if ADK session state sets `csql_read_only=true`), only read-safe tools are exposed.
// Write tools (`sandbox_restore`, `eval_migration`, `fuzz_schema`, `subset_masked`) are exposed only when
// `Client.AllowWrites()` is enabled and session state does not restrict writes.
func (t *Toolset) Tools(ctx agent.ReadonlyContext) ([]tool.Tool, error) {
	allowWrites := t.client.AllowWrites()
	if ctx != nil && ctx.ReadonlyState() != nil {
		if v, err := ctx.ReadonlyState().Get("csql_read_only"); err == nil {
			if ro, ok := v.(bool); ok && ro {
				allowWrites = false
			}
		}
		if v, err := ctx.ReadonlyState().Get("allow_writes"); err == nil {
			if aw, ok := v.(bool); ok && !aw {
				allowWrites = false
			}
		}
	}

	out := make([]tool.Tool, 0, len(t.readOnlyTools)+len(t.writeTools))
	out = append(out, t.readOnlyTools...)
	if allowWrites {
		out = append(out, t.writeTools...)
	}
	return out, nil
}

// AgentConfig configures a turnkey Google ADK-Go Cloud SQL / Multi-Cloud DBA & Migration LlmAgent.
type AgentConfig struct {
	Name        string
	Model       model.LLM
	Instruction string
	Toolset     *Toolset
}

// NewDBAAgent creates a ready-to-run Google ADK `llmagent` pre-equipped with the csql-data Toolset.
func NewDBAAgent(cfg AgentConfig) (agent.Agent, error) {
	if cfg.Model == nil {
		return nil, fmt.Errorf("NewDBAAgent requires a non-nil ADK model.LLM")
	}
	name := cfg.Name
	if name == "" {
		name = "csql_data_dba_agent"
	}
	ts := cfg.Toolset
	if ts == nil {
		var err error
		ts, err = NewToolset(Config{RequireConfirmationForWrites: true})
		if err != nil {
			return nil, err
		}
	}
	instr := cfg.Instruction
	if instr == "" {
		instr = "You are a principal Google Cloud SQL & multi-cloud database SRE. Always run preflight, schema context, impact simulation, or cloud_doctor checks before proposing database changes, and use sandbox snapshots before testing migrations."
	}
	return llmagent.New(llmagent.Config{
		Name:        name,
		Model:       cfg.Model,
		Description: "Multi-cloud database migration, PII anonymization, sandbox rollback, Redis/NoSQL, and GCP Cloud SQL posture agent powered by csql-data.",
		Instruction: instr,
		Toolsets:    []tool.Toolset{ts},
	})
}

func buildReadOnlyTools(c *csqldata.Client) ([]tool.Tool, error) {
	var out []tool.Tool
	add := func(t tool.Tool, err error) error {
		if err != nil {
			return err
		}
		out = append(out, t)
		return nil
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "preflight_audit",
		Description: "Run DMS & PostgreSQL migration pre-flight readiness checks (missing PKs, NUL bytes, zero dates, >30MB rows) and generate Fix-It SQL.",
	}, func(ctx agent.ToolContext, args csqldata.PreflightArgs) (csqldata.PreflightReport, error) {
		return c.Preflight(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "convert_ddl",
		Description: "Convert MySQL, SQL Server, Oracle, or SQLite DDL into 2-phase PostgreSQL, AlloyDB, or Spanner-PG DDL with readiness assessment.",
	}, func(ctx agent.ToolContext, args csqldata.ConvertDDLArgs) (csqldata.ConvertResult, error) {
		return c.ConvertDDL(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "pii_scan",
		Description: "Scan flat columns and nested JSON/JSONB columns for PII/PCI/HIPAA fields and generate a compliance-tagged pii-policy.yaml.",
	}, func(ctx agent.ToolContext, args csqldata.PIIScanArgs) (csqldata.PIIScanReport, error) {
		return c.PIIScan(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "get_schema_context",
		Description: "Progressively compile only the query-relevant tables + 1-hop FK neighbors strictly within an LLM token budget.",
	}, func(ctx agent.ToolContext, args csqldata.SchemaContextArgs) (csqldata.SchemaContextResult, error) {
		return c.GetSchemaContext(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "sandbox_snapshot",
		Description: "Take a named pre-action checkpoint of a sandbox database before agent edits or migrations.",
	}, func(ctx agent.ToolContext, args csqldata.SandboxSnapshotArgs) (csqldata.SandboxMeta, error) {
		return c.SandboxSnapshot(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "sandbox_diff",
		Description: "Compute a compact, DLP-scrubbed schema & row-level delta between a saved sandbox snapshot and the live DB.",
	}, func(ctx agent.ToolContext, args csqldata.SandboxDiffArgs) (csqldata.SandboxDiffReport, error) {
		return c.SandboxDiff(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "impact_simulate",
		Description: "Simulate PostgreSQL/Cloud SQL disk footprint, WAL MB/s, XID wraparound risk, PITR archive & Immutable Backup Vault cost.",
	}, func(ctx agent.ToolContext, args csqldata.ImpactSimArgs) (csqldata.ImpactReport, error) {
		return c.ImpactSimulate(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "vector_benchmark",
		Description: "Benchmark clustered pgvector/AlloyDB ScaNN Recall@K vs p99 latency and generate zero-downtime CONCURRENTLY vector index DDL.",
	}, func(ctx agent.ToolContext, args csqldata.VectorBenchmarkArgs) (csqldata.VectorReport, error) {
		return c.VectorBenchmark(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "cloud_doctor",
		Description: "Audit GCP Cloud SQL, AWS RDS/Aurora, and Azure SQL Terraform & Cloud Run YAML for secrets, CMEK IAM, and VPC misconfigurations.",
	}, func(ctx agent.ToolContext, args csqldata.CloudDoctorArgs) (csqldata.CloudDoctorReport, error) {
		return c.CloudDoctor(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "scan_app_sql",
		Description: "Scan an application code directory for MySQL/SQL Server/Oracle SQL idioms and emit PostgreSQL rewrite diffs.",
	}, func(ctx agent.ToolContext, args csqldata.ScanAppArgs) (csqldata.ScanAppReport, error) {
		return c.ScanAppSQL(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "migrate_roles",
		Description: "Convert MySQL/SQL Server/Oracle GRANT scripts into PostgreSQL RBAC SQL + Cloud SQL IAM user commands.",
	}, func(ctx agent.ToolContext, args csqldata.MigrateRolesArgs) (csqldata.MigrateRolesResult, error) {
		return c.MigrateRoles(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "dr_drill",
		Description: "Run an automated DR & immutable backup restore drill measuring Actual RTO/RPO vs SLA and SHA-256 tamper integrity.",
	}, func(ctx agent.ToolContext, args csqldata.DRDrillArgs) (csqldata.DRDrillCertificate, error) {
		return c.DRDrill(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "redis_audit",
		Description: "Audit Redis/Valkey (Memorystore, ElastiCache, Azure Cache) for Big Keys, missing TTLs, and leaked PII/JWTs.",
	}, func(ctx agent.ToolContext, args csqldata.RedisAuditArgs) (csqldata.RedisAuditReport, error) {
		return c.RedisAudit(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "nosql_convert",
		Description: "Infer schema & generate PostgreSQL JSONB (+ GIN) or normalized DDL from MongoDB, DocumentDB, or DynamoDB JSON.",
	}, func(ctx agent.ToolContext, args csqldata.NoSQLConvertArgs) (csqldata.NoSQLConvertReport, error) {
		return c.NoSQLConvert(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:        "generate_dossier",
		Description: "Generate a unified Executive Migration Readiness & Compliance Dossier (HTML + JSON) combining preflight, assess, pii-scan, scan-app, cloud-doctor & impact-sim.",
	}, func(ctx agent.ToolContext, args csqldata.DossierArgs) (csqldata.DossierReport, error) {
		return c.GenerateDossier(ctx, args)
	})); err != nil {
		return nil, err
	}

	return out, nil
}

func buildWriteTools(c *csqldata.Client, requireConfirm bool) ([]tool.Tool, error) {
	var out []tool.Tool
	add := func(t tool.Tool, err error) error {
		if err != nil {
			return err
		}
		out = append(out, t)
		return nil
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "sandbox_restore",
		Description:         "Roll back a sandbox database to a previously saved snapshot in one call.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.SandboxRestoreArgs) (csqldata.SandboxRestoreReport, error) {
		return c.SandboxRestore(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "eval_migration",
		Description:         "Evaluate up.sql + down.sql for PostgreSQL lock hazards and byte-for-byte reversibility in a sandbox DB.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.EvalMigrationArgs) (csqldata.EvalMigrationReport, error) {
		return c.EvalMigration(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "fuzz_schema",
		Description:         "Inject deterministic adversarial boundary values into a sandbox DB to test constraints & UTF-8/NULL handling.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.FuzzArgs) (csqldata.FuzzReport, error) {
		return c.Fuzz(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "subset_masked",
		Description:         "Extract an FK-consistent percentage slice with deterministic flat + JSONB PII anonymization to disk, gs://, s3://, or az://.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.SubsetArgs) (csqldata.SubsetReport, error) {
		return c.Subset(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "cloud_cp",
		Description:         "Stream objects directly across s3://, gs://, az://, and local disk with SHA-256 verification and optional --mask-pii, --sanitize, or --to-parquet.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.CloudCopyArgs) (csqldata.CloudCopyReport, error) {
		return c.CloudCopy(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "ai_fix_migration",
		Description:         "Auto-repair failing or lock-hazardous SQL migrations using Gemini or deterministic heuristics and verify them inside eval-migration sandbox.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.AIFixArgs) (csqldata.AIFixReport, error) {
		return c.AIFixMigration(ctx, args)
	})); err != nil {
		return nil, err
	}

	if err := add(functiontool.New(functiontool.Config{
		Name:                "pipeline_run",
		Description:         "Execute a declarative YAML/JSON migration pipeline DAG with durable resume checkpoints and automatic sandbox rollback on failure.",
		RequireConfirmation: requireConfirm,
	}, func(ctx agent.ToolContext, args csqldata.PipelineRunArgs) (csqldata.PipelineReport, error) {
		return c.PipelineRun(ctx, args)
	})); err != nil {
		return nil, err
	}

	return out, nil
}
