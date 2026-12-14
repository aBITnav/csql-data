// Package csqldata provides an importable, in-process Go SDK for the entire csql-data engine
// (multi-cloud migrations, PII/JSONB subsetting, sandbox snapshot/diff/restore, migration eval,
// adversarial fuzzing, Cloud SQL/AWS/Azure Terraform auditing, DR drills, Redis & NoSQL -> PG JSONB)
// with built-in Confused-Deputy policy enforcement and inline DLP scrubbing — zero CLI subprocesses required.
package csqldata

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/aBITnav/csql-data/internal/aifix"
	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/cloudcp"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/dossier"
	"github.com/aBITnav/csql-data/internal/drdrill"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/fuzzer"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/mcp"
	"github.com/aBITnav/csql-data/internal/nosql"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/pipeline"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/redisops"
	"github.com/aBITnav/csql-data/internal/roles"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/storage"
	"github.com/aBITnav/csql-data/internal/subset"
	"github.com/aBITnav/csql-data/internal/vector"
)

// Policy defines security boundaries enforced on every in-process SDK & ADK tool invocation.
type Policy struct {
	AllowedSources    []string `json:"allowedSources,omitempty"`
	DeniedTables      []string `json:"deniedTables,omitempty"`
	EnforcedTenantID  string   `json:"enforcedTenantId,omitempty"`
	DLPScrubResponses bool     `json:"dlpScrubResponses"`
	DLPSalt           string   `json:"dlpSalt,omitempty"`
	AllowWrites       bool     `json:"allowWrites"`
	AgentID           string   `json:"agentId,omitempty"`
	UserIdentity      string   `json:"userIdentity,omitempty"`
}

// DefaultPolicy enables inline DLP scrubbing and read-safe defaults.
func DefaultPolicy() Policy {
	return Policy{
		DLPScrubResponses: true,
		DLPSalt:           "csql-sdk-dlp-v4",
		AllowWrites:       false,
		AgentID:           "csql-data-sdk",
	}
}

// Config configures a reusable, goroutine-safe csqldata.Client.
type Config struct {
	Policy   Policy
	AuditOut io.Writer
}

// Client is the primary importable Go SDK entrypoint for csql-data.
type Client struct {
	policy   mcp.Policy
	auditOut io.Writer
}

// New constructs a new in-process csqldata.Client.
func New(cfg Config) *Client {
	p := cfg.Policy
	if p.DLPSalt == "" {
		p.DLPSalt = "csql-sdk-dlp-v4"
	}
	if p.AgentID == "" {
		p.AgentID = "csql-data-sdk"
	}
	return &Client{
		policy: mcp.Policy{
			AllowedSources:    p.AllowedSources,
			DeniedTables:      p.DeniedTables,
			EnforcedTenantID:  p.EnforcedTenantID,
			DLPScrubResponses: p.DLPScrubResponses,
			DLPSalt:           p.DLPSalt,
			AllowWrites:       p.AllowWrites,
			AgentID:           p.AgentID,
			UserIdentity:      p.UserIdentity,
		},
		auditOut: cfg.AuditOut,
	}
}

// AllowWrites reports whether mutating SDK/ADK operations are permitted by Policy.
func (c *Client) AllowWrites() bool { return c.policy.AllowWrites }

// Policy returns a copy of the active security policy.
func (c *Client) Policy() Policy {
	return Policy{
		AllowedSources:    append([]string(nil), c.policy.AllowedSources...),
		DeniedTables:      append([]string(nil), c.policy.DeniedTables...),
		EnforcedTenantID:  c.policy.EnforcedTenantID,
		DLPScrubResponses: c.policy.DLPScrubResponses,
		DLPSalt:           c.policy.DLPSalt,
		AllowWrites:       c.policy.AllowWrites,
		AgentID:           c.policy.AgentID,
		UserIdentity:      c.policy.UserIdentity,
	}
}

func (c *Client) checkSource(uri string) error {
	return c.policy.CheckSourceAllowed(uri)
}

func (c *Client) checkTables(text string) error {
	return c.policy.CheckTablesAllowed(text)
}

func scrubTyped[T any](pol mcp.Policy, v T) T {
	if !pol.DLPScrubResponses {
		return v
	}
	cleaned, _ := mcp.ScrubPayload(v, pol.DLPSalt)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return v
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return v
	}
	return out
}

// --- Strongly-Typed Args & Result Types (Exported with jsonschema tags for ADK-Go!) ---

type PreflightArgs struct {
	Source        string `json:"source,omitempty" jsonschema:"Live database URI (cloudsql://, postgres://, mysql://, rds://, azuresql://, sqlserver://, oracle://, sqlite://)."`
	DDL           string `json:"ddl,omitempty" jsonschema:"Optional offline SQL DDL script to audit when Source is omitted."`
	SourceEngine  string `json:"source_engine,omitempty" jsonschema:"Source engine hint (mysql, sqlserver, oracle, postgres, sqlite)."`
	TargetDialect string `json:"target_dialect,omitempty" jsonschema:"Target Google Cloud SQL dialect: postgres, alloydb, or spanner-pg."`
	SampleRows    int    `json:"sample_rows,omitempty" jsonschema:"Max rows sampled per table for NUL byte, UTF-8, zero-date, and >30MB row checks."`
}

type ConvertDDLArgs struct {
	DDL           string `json:"ddl" jsonschema:"Source MySQL, SQL Server, Oracle, or SQLite DDL script."`
	SourceEngine  string `json:"source_engine" jsonschema:"Source database engine: mysql, sqlserver, oracle, or sqlite."`
	TargetDialect string `json:"target_dialect,omitempty" jsonschema:"Target dialect: postgres, alloydb, or spanner-pg."`
}

type PIIScanArgs struct {
	Source     string `json:"source" jsonschema:"Live database URI to scan across flat columns and nested JSON/JSONB payloads."`
	SampleRows int    `json:"sample_rows,omitempty" jsonschema:"Rows sampled per table (default 250)."`
}

type SubsetArgs struct {
	Source   string  `json:"source" jsonschema:"Source database URI."`
	OutURI   string  `json:"out" jsonschema:"Output csdp/v1 bundle directory or gs://, s3://, az:// URI."`
	Percent  float64 `json:"percent,omitempty" jsonschema:"Percentage of root rows to sample (1..100, default 10)."`
	MaskPII  bool    `json:"mask_pii,omitempty" jsonschema:"Deterministically mask flat and nested JSONB PII in transit."`
	Sanitize bool    `json:"sanitize,omitempty" jsonschema:"Strip NUL bytes, repair UTF-8, and map MySQL zero dates to NULL."`
	Endpoint string  `json:"endpoint,omitempty" jsonschema:"Optional custom GCS/S3/Azure endpoint."`
}

type SchemaContextArgs struct {
	Source      string `json:"source" jsonschema:"Live database URI."`
	Query       string `json:"query" jsonschema:"Natural-language question or feature description to select relevant tables and 1-hop FK neighbors."`
	TokenBudget int    `json:"token_budget,omitempty" jsonschema:"Max LLM token budget for compiled schema context (default 1500)."`
}

type SandboxSnapshotArgs struct {
	Source   string `json:"source" jsonschema:"Sandbox database URI."`
	Name     string `json:"name" jsonschema:"Unique checkpoint name (e.g. before_migration)."`
	StoreDir string `json:"store_dir,omitempty" jsonschema:"Snapshot directory (default .csql-sandboxes)."`
}

type SandboxDiffArgs struct {
	Source    string `json:"source" jsonschema:"Sandbox database URI."`
	Name      string `json:"name" jsonschema:"Baseline snapshot name to compare against."`
	StoreDir  string `json:"store_dir,omitempty" jsonschema:"Snapshot directory."`
	MaxSample int    `json:"max_sample,omitempty" jsonschema:"Max changed sample rows per table."`
}

type SandboxRestoreArgs struct {
	Source   string `json:"source" jsonschema:"Sandbox database URI to roll back."`
	Name     string `json:"name" jsonschema:"Snapshot name to restore."`
	StoreDir string `json:"store_dir,omitempty" jsonschema:"Snapshot directory."`
}

type EvalMigrationArgs struct {
	Source      string `json:"source" jsonschema:"Sandbox database URI."`
	UpSQL       string `json:"up_sql" jsonschema:"Forward migration SQL script to evaluate."`
	DownSQL     string `json:"down_sql,omitempty" jsonschema:"Optional rollback SQL script verified for byte-for-byte reversibility."`
	FailOnLocks bool   `json:"fail_on_locks,omitempty" jsonschema:"Fail evaluation on BLOCKER PostgreSQL lock hazards (default true)."`
}

type FuzzArgs struct {
	Target       string `json:"target" jsonschema:"Sandbox database URI to fuzz with adversarial boundary values."`
	RowsPerTable int    `json:"rows,omitempty" jsonschema:"Boundary rows per table (default 20)."`
	Seed         int64  `json:"seed,omitempty" jsonschema:"Deterministic seed."`
}

type ImpactSimArgs struct {
	Rows               int64   `json:"rows" jsonschema:"Total rows to bulk load or migrate."`
	AvgRowBytes        int     `json:"avg_row_bytes,omitempty" jsonschema:"Average payload bytes per row (default 256)."`
	Indexes            int     `json:"indexes,omitempty" jsonschema:"Number of secondary indexes (default 3)."`
	Mode               string  `json:"mode,omitempty" jsonschema:"Load mode: copy_logged, copy_unlogged, or row_by_row."`
	DurationMinutes    float64 `json:"duration_minutes,omitempty" jsonschema:"Target migration duration in minutes."`
	PITRRetentionDays  int     `json:"pitr_days,omitempty" jsonschema:"Cloud SQL PITR retention days (default 7)."`
	ImmutableVaultDays int     `json:"vault_days,omitempty" jsonschema:"Immutable Backup Vault retention days (default 30)."`
}

type VectorBenchmarkArgs struct {
	Dims      int    `json:"dims,omitempty" jsonschema:"Embedding vector dimensions (e.g. 128, 768, 1536)."`
	Rows      int    `json:"rows,omitempty" jsonschema:"Synthetic clustered corpus size."`
	IndexType string `json:"index_type,omitempty" jsonschema:"Index algorithm: hnsw, ivfflat, or scann."`
	TableName string `json:"table,omitempty" jsonschema:"Target table name for zero-downtime CONCURRENTLY DDL."`
}

type CloudDoctorArgs struct {
	Dir string `json:"dir" jsonschema:"Infrastructure directory containing GCP Cloud SQL, AWS RDS, or Azure SQL Terraform / Cloud Run YAML."`
}

type ScanAppArgs struct {
	Dir       string `json:"dir" jsonschema:"Application repository root directory to scan for non-PostgreSQL SQL dialect idioms."`
	EmitPatch bool   `json:"emit_patch,omitempty" jsonschema:"Include unified diff PostgreSQL rewrite patch."`
}

type MigrateRolesArgs struct {
	GrantsSQL    string `json:"grants_sql" jsonschema:"MySQL SHOW GRANTS, SQL Server GRANT/ALTER ROLE, or Oracle GRANT script."`
	SourceEngine string `json:"source_engine" jsonschema:"Source engine: mysql, sqlserver, or oracle."`
	IAMDomain    string `json:"iam_domain,omitempty" jsonschema:"Optional Cloud SQL IAM domain e.g. my-project.iam."`
}

type DRDrillArgs struct {
	ArchiveURI string  `json:"archive" jsonschema:"Path or gs://, s3://, az:// URI to csdp/v1 archive."`
	Endpoint   string  `json:"endpoint,omitempty" jsonschema:"Optional custom object store endpoint."`
	RTOSLASec  float64 `json:"rto_sla_sec,omitempty" jsonschema:"Max allowed RTO in seconds (default 300)."`
	RPOSLAMin  float64 `json:"rpo_sla_min,omitempty" jsonschema:"Max allowed backup RPO age in minutes (default 1440)."`
}

type RedisAuditArgs struct {
	Source      string `json:"source" jsonschema:"Redis/Valkey URI (redis:// or rediss://)."`
	Pattern     string `json:"pattern,omitempty" jsonschema:"Key glob pattern (default *)."`
	BigKeyBytes int    `json:"big_key_bytes,omitempty" jsonschema:"Big-key warning threshold in bytes."`
}

type NoSQLConvertArgs struct {
	Payload       string `json:"payload" jsonschema:"MongoDB Extended JSON, AWS DynamoDB JSON, or NDJSON documents."`
	Table         string `json:"table" jsonschema:"Target PostgreSQL table name."`
	SourceFormat  string `json:"format,omitempty" jsonschema:"Input dialect: auto, mongo, dynamodb, or ndjson."`
	TargetMode    string `json:"mode,omitempty" jsonschema:"Target PG layout: jsonb or normalized."`
	TargetDialect string `json:"target_dialect,omitempty" jsonschema:"Target dialect: postgres, alloydb, or spanner-pg."`
}

type DossierArgs struct {
	Title         string `json:"title,omitempty" jsonschema:"Executive report title."`
	Source        string `json:"source,omitempty" jsonschema:"Optional live database URI."`
	AppDir        string `json:"app_dir,omitempty" jsonschema:"Optional application source directory."`
	InfraDir      string `json:"infra_dir,omitempty" jsonschema:"Optional Terraform / Cloud Run YAML directory."`
	TargetDialect string `json:"target_dialect,omitempty" jsonschema:"Target dialect: postgres, alloydb, or spanner-pg."`
	OutDir        string `json:"out_dir,omitempty" jsonschema:"Optional directory to write migration-dossier.html and migration-dossier.json."`
}

type CloudCopyArgs struct {
	From         string `json:"from" jsonschema:"Source path or cloud URI (local, gs://, s3://, az://)."`
	To           string `json:"to" jsonschema:"Destination path or cloud URI (local, gs://, s3://, az://)."`
	FromEndpoint string `json:"from_endpoint,omitempty" jsonschema:"Optional custom source endpoint."`
	ToEndpoint   string `json:"to_endpoint,omitempty" jsonschema:"Optional custom destination endpoint."`
	MaskPII      bool   `json:"mask_pii,omitempty" jsonschema:"Deterministically mask PII in transit."`
	Sanitize     bool   `json:"sanitize,omitempty" jsonschema:"Strip NUL bytes, invalid UTF-8, and MySQL zero dates in transit."`
	ToParquet    bool   `json:"to_parquet,omitempty" jsonschema:"Convert .jsonl/.jsonl.gz objects to Apache Parquet on the fly."`
}

type AIFixArgs struct {
	Source      string `json:"source" jsonschema:"Sandbox database URI."`
	UpSQL       string `json:"up_sql" jsonschema:"Forward migration SQL script to auto-repair and sandbox-verify."`
	DownSQL     string `json:"down_sql,omitempty" jsonschema:"Optional rollback SQL script."`
	Provider    string `json:"provider,omitempty" jsonschema:"Repair provider: heuristic (default) or gemini."`
	Model       string `json:"model,omitempty" jsonschema:"Gemini model name when provider=gemini."`
	MaxAttempts int    `json:"max_attempts,omitempty" jsonschema:"Maximum repair iterations (default 3)."`
}

type PipelineRunArgs struct {
	SpecYAML       string `json:"spec_yaml" jsonschema:"Declarative YAML or JSON pipeline DAG specification."`
	CheckpointFile string `json:"checkpoint_file,omitempty" jsonschema:"Optional durable resume checkpoint file."`
	Resume         bool   `json:"resume,omitempty" jsonschema:"Resume from checkpoint."`
	DryRun         bool   `json:"dry_run,omitempty" jsonschema:"Plan DAG without executing steps."`
}

// --- Public In-Process SDK Methods ---

func (c *Client) Preflight(ctx context.Context, args PreflightArgs) (preflight.Report, error) {
	if err := c.checkSource(args.Source); err != nil {
		return preflight.Report{}, err
	}
	td, err := convert.ParseTargetDialect(args.TargetDialect)
	if err != nil {
		return preflight.Report{}, err
	}
	opts := preflight.Options{SampleRows: args.SampleRows, TargetDialect: td}
	if strings.TrimSpace(args.DDL) != "" {
		eng, err := conn.ParseEngine(args.SourceEngine)
		if err != nil {
			eng = conn.EngineMySQL
		}
		ds, err := catalog.ParseDDL(args.DDL, eng)
		if err != nil {
			return preflight.Report{}, err
		}
		opts.Engine = eng
		opts.Schema = &ds
		return preflight.Run(ctx, opts)
	}
	if args.Source == "" {
		return preflight.Report{}, fmt.Errorf("Preflight requires either Source URI or DDL")
	}
	h, err := conn.Open(ctx, args.Source, args.SourceEngine, 4)
	if err != nil {
		return preflight.Report{}, err
	}
	defer h.Close()
	opts.DB = h.DB
	opts.Engine = h.Target.Engine
	opts.Database = h.Target.Database
	return preflight.Run(ctx, opts)
}

func (c *Client) ConvertDDL(_ context.Context, args ConvertDDLArgs) (convert.Result, error) {
	eng, err := conn.ParseEngine(args.SourceEngine)
	if err != nil {
		return convert.Result{}, err
	}
	td, err := convert.ParseTargetDialect(args.TargetDialect)
	if err != nil {
		return convert.Result{}, err
	}
	ds, err := catalog.ParseDDL(args.DDL, eng)
	if err != nil {
		return convert.Result{}, err
	}
	opts := convert.DefaultOptions()
	opts.TargetDialect = td
	return convert.ToPostgres(ds, opts), nil
}

func (c *Client) PIIScan(ctx context.Context, args PIIScanArgs) (pii.ScanReport, error) {
	if err := c.checkSource(args.Source); err != nil {
		return pii.ScanReport{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return pii.ScanReport{}, err
	}
	defer h.Close()
	return pii.Scan(ctx, pii.ScanOptions{DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database, SampleRows: args.SampleRows})
}

func (c *Client) Subset(ctx context.Context, args SubsetArgs) (subset.Report, error) {
	if err := c.checkSource(args.Source); err != nil {
		return subset.Report{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return subset.Report{}, err
	}
	defer h.Close()
	st, err := storage.Open(ctx, args.OutURI, args.Endpoint)
	if err != nil {
		return subset.Report{}, err
	}
	defer st.Close()
	return subset.Run(ctx, subset.Options{
		SourceDB: h.DB,
		Engine:   h.Target.Engine,
		Database: h.Target.Database,
		Store:    st,
		Percent:  args.Percent,
		MaskPII:  args.MaskPII,
		Sanitize: args.Sanitize,
	})
}

func (c *Client) GetSchemaContext(ctx context.Context, args SchemaContextArgs) (mcp.SchemaContextResult, error) {
	if err := c.checkSource(args.Source); err != nil {
		return mcp.SchemaContextResult{}, err
	}
	if err := c.checkTables(args.Query); err != nil {
		return mcp.SchemaContextResult{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return mcp.SchemaContextResult{}, err
	}
	defer h.Close()
	ds, err := catalog.Introspect(ctx, h.DB, h.Target.Engine, h.Target.Database)
	if err != nil {
		return mcp.SchemaContextResult{}, err
	}
	return mcp.BuildSchemaContext(ds, args.Query, args.TokenBudget, c.policy.DeniedTables), nil
}

func (c *Client) SandboxSnapshot(ctx context.Context, args SandboxSnapshotArgs) (sandbox.Meta, error) {
	if err := c.checkSource(args.Source); err != nil {
		return sandbox.Meta{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return sandbox.Meta{}, err
	}
	defer h.Close()
	return sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
		DB:         h.DB,
		Engine:     h.Target.Engine,
		Database:   h.Target.Database,
		SQLiteFile: h.Target.Raw,
		StoreDir:   args.StoreDir,
		Name:       args.Name,
	})
}

func (c *Client) SandboxDiff(ctx context.Context, args SandboxDiffArgs) (sandbox.DiffReport, error) {
	if err := c.checkSource(args.Source); err != nil {
		return sandbox.DiffReport{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return sandbox.DiffReport{}, err
	}
	defer h.Close()
	rep, err := sandbox.Diff(ctx, h.DB, h.Target.Engine, h.Target.Database, args.StoreDir, args.Name, args.MaxSample)
	if err != nil {
		return rep, err
	}
	return scrubTyped(c.policy, rep), nil
}

func (c *Client) SandboxRestore(ctx context.Context, args SandboxRestoreArgs) (sandbox.RestoreReport, error) {
	if !c.policy.AllowWrites {
		return sandbox.RestoreReport{}, fmt.Errorf("guardrail blocked: SandboxRestore requires Policy.AllowWrites=true")
	}
	if err := c.checkSource(args.Source); err != nil {
		return sandbox.RestoreReport{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return sandbox.RestoreReport{}, err
	}
	defer h.Close()
	return sandbox.Restore(ctx, h.DB, h.Target.Engine, args.StoreDir, args.Name, "")
}

func (c *Client) EvalMigration(ctx context.Context, args EvalMigrationArgs) (evalmig.Report, error) {
	if !c.policy.AllowWrites {
		return evalmig.Report{}, fmt.Errorf("guardrail blocked: EvalMigration requires Policy.AllowWrites=true")
	}
	if err := c.checkSource(args.Source); err != nil {
		return evalmig.Report{}, err
	}
	if err := c.checkTables(args.UpSQL + "\n" + args.DownSQL); err != nil {
		return evalmig.Report{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return evalmig.Report{}, err
	}
	defer h.Close()
	return evalmig.Run(ctx, evalmig.Options{
		DB:          h.DB,
		Engine:      h.Target.Engine,
		Database:    h.Target.Database,
		UpSQL:       args.UpSQL,
		DownSQL:     args.DownSQL,
		FailOnLocks: true,
	})
}

func (c *Client) Fuzz(ctx context.Context, args FuzzArgs) (fuzzer.Report, error) {
	if !c.policy.AllowWrites {
		return fuzzer.Report{}, fmt.Errorf("guardrail blocked: Fuzz requires Policy.AllowWrites=true")
	}
	if err := c.checkSource(args.Target); err != nil {
		return fuzzer.Report{}, err
	}
	h, err := conn.Open(ctx, args.Target, "", 4)
	if err != nil {
		return fuzzer.Report{}, err
	}
	defer h.Close()
	return fuzzer.Run(ctx, fuzzer.Options{DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database, RowsPerTable: args.RowsPerTable, Seed: args.Seed})
}

func (c *Client) ImpactSimulate(_ context.Context, args ImpactSimArgs) (impact.Report, error) {
	return impact.Simulate(impact.Input{
		Rows:               args.Rows,
		AvgRowBytes:        args.AvgRowBytes,
		IndexCount:         args.Indexes,
		BulkLoadMode:       args.Mode,
		DurationMinutes:    args.DurationMinutes,
		PITRRetentionDays:  args.PITRRetentionDays,
		ImmutableVaultDays: args.ImmutableVaultDays,
	}), nil
}

func (c *Client) VectorBenchmark(_ context.Context, args VectorBenchmarkArgs) (vector.BenchmarkReport, error) {
	return vector.RunBenchmark(vector.Options{
		Dims:      args.Dims,
		Rows:      args.Rows,
		IndexType: args.IndexType,
		TableName: args.TableName,
	}), nil
}

func (c *Client) CloudDoctor(_ context.Context, args CloudDoctorArgs) (gcpops.DoctorReport, error) {
	return gcpops.RunDoctor(args.Dir)
}

func (c *Client) ScanAppSQL(_ context.Context, args ScanAppArgs) (appscan.Report, error) {
	return appscan.ScanDir(args.Dir, args.EmitPatch)
}

func (c *Client) MigrateRoles(_ context.Context, args MigrateRolesArgs) (roles.Result, error) {
	eng, err := conn.ParseEngine(args.SourceEngine)
	if err != nil {
		return roles.Result{}, err
	}
	return roles.ConvertGrants(args.GrantsSQL, roles.Options{SourceEngine: eng, IAMDomain: args.IAMDomain}), nil
}

func (c *Client) DRDrill(ctx context.Context, args DRDrillArgs) (drdrill.Certificate, error) {
	return drdrill.Run(ctx, drdrill.Options{
		ArchiveURI:  args.ArchiveURI,
		GCSEndpoint: args.Endpoint,
		RTOSLASec:   args.RTOSLASec,
		RPOSLAMin:   args.RPOSLAMin,
	})
}

func (c *Client) RedisAudit(ctx context.Context, args RedisAuditArgs) (redisops.AuditReport, error) {
	if err := c.checkSource(args.Source); err != nil {
		return redisops.AuditReport{}, err
	}
	return redisops.Audit(ctx, args.Source, args.Pattern, 0, args.BigKeyBytes)
}

func (c *Client) NoSQLConvert(ctx context.Context, args NoSQLConvertArgs) (nosql.ConvertReport, error) {
	td, err := convert.ParseTargetDialect(args.TargetDialect)
	if err != nil {
		return nosql.ConvertReport{}, err
	}
	return nosql.Import(ctx, strings.NewReader(args.Payload), nil, conn.EnginePostgres, nosql.ConvertOptions{
		Table:         args.Table,
		SourceFormat:  nosql.SourceFormat(args.SourceFormat),
		TargetMode:    nosql.TargetMode(args.TargetMode),
		TargetDialect: td,
	})
}

func (c *Client) GenerateDossier(ctx context.Context, args DossierArgs) (dossier.Dossier, error) {
	if args.Source != "" {
		if err := c.checkSource(args.Source); err != nil {
			return dossier.Dossier{}, err
		}
	}
	return dossier.Generate(ctx, dossier.Options{
		Title:         args.Title,
		SourceURI:     args.Source,
		AppDir:        args.AppDir,
		InfraDir:      args.InfraDir,
		TargetDialect: args.TargetDialect,
		OutDir:        args.OutDir,
	})
}

func (c *Client) CloudCopy(ctx context.Context, args CloudCopyArgs) (cloudcp.Report, error) {
	if !c.policy.AllowWrites {
		return cloudcp.Report{}, fmt.Errorf("guardrail blocked: CloudCopy requires Policy.AllowWrites=true")
	}
	return cloudcp.Copy(ctx, cloudcp.Options{
		FromURI:      args.From,
		ToURI:        args.To,
		FromEndpoint: args.FromEndpoint,
		ToEndpoint:   args.ToEndpoint,
		MaskPII:      args.MaskPII,
		Sanitize:     args.Sanitize,
		ToParquet:    args.ToParquet,
	})
}

func (c *Client) AIFixMigration(ctx context.Context, args AIFixArgs) (aifix.Report, error) {
	if !c.policy.AllowWrites {
		return aifix.Report{}, fmt.Errorf("guardrail blocked: AIFixMigration requires Policy.AllowWrites=true")
	}
	if err := c.checkSource(args.Source); err != nil {
		return aifix.Report{}, err
	}
	if err := c.checkTables(args.UpSQL + "\n" + args.DownSQL); err != nil {
		return aifix.Report{}, err
	}
	h, err := conn.Open(ctx, args.Source, "", 4)
	if err != nil {
		return aifix.Report{}, err
	}
	defer h.Close()

	var fixer aifix.Fixer = aifix.HeuristicFixer{}
	if strings.EqualFold(args.Provider, "gemini") {
		fixer = &aifix.GeminiFixer{Model: args.Model}
	}
	return aifix.Run(ctx, aifix.Options{
		DB:          h.DB,
		Engine:      h.Target.Engine,
		Database:    h.Target.Database,
		UpSQL:       args.UpSQL,
		DownSQL:     args.DownSQL,
		FailOnLocks: true,
		MaxAttempts: args.MaxAttempts,
		Fixer:       fixer,
	})
}

func (c *Client) PipelineRun(ctx context.Context, args PipelineRunArgs) (pipeline.Report, error) {
	if !c.policy.AllowWrites && !args.DryRun {
		return pipeline.Report{}, fmt.Errorf("guardrail blocked: PipelineRun requires Policy.AllowWrites=true (or dry_run=true)")
	}
	spec, err := pipeline.ParseSpec([]byte(args.SpecYAML))
	if err != nil {
		return pipeline.Report{}, err
	}
	return pipeline.Run(ctx, spec, pipeline.RunOptions{
		CheckpointFile: args.CheckpointFile,
		Resume:         args.Resume,
		DryRun:         args.DryRun,
	})
}
