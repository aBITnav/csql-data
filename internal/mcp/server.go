package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/evalmig"
	"github.com/aBITnav/csql-data/internal/fuzzer"
	"github.com/aBITnav/csql-data/internal/gcpops"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/roles"
	"github.com/aBITnav/csql-data/internal/sandbox"
	"github.com/aBITnav/csql-data/internal/vector"
	"github.com/aBITnav/csql-data/internal/verify"
)

// Server implements a policy-governed, DLP-scrubbed Model Context Protocol (MCP) JSON-RPC 2.0 server
// over stdio so AI coding agents (Claude Code, Cursor, Antigravity) can safely run csql-data workflows.
type Server struct {
	AllowWrites bool // shortcut synced into Policy.AllowWrites
	Policy      Policy
	AuditOut    io.Writer // optional Cloud Logging JSON audit stream
	In          io.Reader
	Out         io.Writer

	auditor *auditLogger
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (s *Server) effectivePolicy() Policy {
	p := s.Policy
	if p.AgentID == "" {
		p.AgentID = "csql-data-mcp-agent"
	}
	if p.DLPSalt == "" {
		p.DLPSalt = "csql-mcp-dlp-v3"
	}
	if s.AllowWrites {
		p.AllowWrites = true
	}
	return p
}

// Serve runs the stdio JSON-RPC 2.0 loop until EOF or context cancellation.
func (s *Server) Serve(ctx context.Context) error {
	if s.In == nil {
		s.In = os.Stdin
	}
	if s.Out == nil {
		s.Out = os.Stdout
	}
	if s.AuditOut != nil && s.auditor == nil {
		s.auditor = &auditLogger{w: s.AuditOut}
	}
	sc := bufio.NewScanner(s.In)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(s.Out)
	enc.SetEscapeHTML(false)

	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error: " + err.Error()}})
			continue
		}
		resp := s.Handle(ctx, req)
		if req.ID == nil && req.Method == "notifications/initialized" {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Handle dispatches a single MCP JSON-RPC 2.0 request.
func (s *Server) Handle(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "csql-data-mcp", "version": "3.0.0"},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": listTools()}}

	case "tools/call":
		var call struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &call); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params: " + err.Error()}}
		}
		if s.AuditOut != nil && s.auditor == nil {
			s.auditor = &auditLogger{w: s.AuditOut}
		}

		pol := s.effectivePolicy()
		t0 := time.Now()
		res, err := s.callTool(ctx, pol, call.Name, call.Arguments)
		if err != nil {
			decision := "ERROR"
			sev := "ERROR"
			if strings.Contains(err.Error(), "policy blocked") || strings.Contains(err.Error(), "guardrail blocked") {
				decision = "BLOCKED"
				sev = "WARNING"
			}
			s.auditor.Log(AuditEvent{
				Severity:       sev,
				Timestamp:      time.Now().UTC(),
				AgentID:        pol.AgentID,
				UserIdentity:   pol.UserIdentity,
				EnforcedTenant: pol.EnforcedTenantID,
				Tool:           call.Name,
				Decision:       decision,
				Reason:         err.Error(),
				LatencyMs:      time.Since(t0).Milliseconds(),
			})
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			}
		}

		// Inline DLP scrubbing before returning response tokens to the LLM!
		var redacted int64
		if pol.DLPScrubResponses {
			res, redacted = ScrubPayload(res, pol.DLPSalt)
		}
		s.auditor.Log(AuditEvent{
			Severity:       "INFO",
			Timestamp:      time.Now().UTC(),
			AgentID:        pol.AgentID,
			UserIdentity:   pol.UserIdentity,
			EnforcedTenant: pol.EnforcedTenantID,
			Tool:           call.Name,
			Decision:       "ALLOW",
			RedactedFields: redacted,
			LatencyMs:      time.Since(t0).Milliseconds(),
		})

		raw, _ := json.MarshalIndent(res, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(raw)}},
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func listTools() []toolSpec {
	return []toolSpec{
		{
			Name:        "preflight_audit",
			Description: "Run DMS & PostgreSQL migration pre-flight readiness checks (missing PKs, NUL bytes, zero dates, >30MB rows) and generate Fix-It SQL.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"source": map[string]any{"type": "string"}, "ddl": map[string]any{"type": "string"}, "source_engine": map[string]any{"type": "string"}}},
		},
		{
			Name:        "pii_scan",
			Description: "Scan a live database (including nested JSON/JSONB columns) for PII/PCI/HIPAA fields and generate a deterministic pii-policy.yaml.",
			InputSchema: map[string]any{"type": "object", "required": []string{"source"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "sample_rows": map[string]any{"type": "integer"}}},
		},
		{
			Name:        "convert_ddl",
			Description: "Convert MySQL, SQL Server, or Oracle DDL into 2-phase PostgreSQL, AlloyDB, or Spanner-PG DDL with readiness assessment.",
			InputSchema: map[string]any{"type": "object", "required": []string{"ddl", "source_engine"}, "properties": map[string]any{"ddl": map[string]any{"type": "string"}, "source_engine": map[string]any{"type": "string"}, "target_dialect": map[string]any{"type": "string"}}},
		},
		{
			Name:        "scan_app_sql",
			Description: "Scan an application code directory for MySQL/SQL Server/Oracle SQL dialect incompatibilities and emit PostgreSQL rewrite patches.",
			InputSchema: map[string]any{"type": "object", "required": []string{"dir"}, "properties": map[string]any{"dir": map[string]any{"type": "string"}, "emit_patch": map[string]any{"type": "boolean"}}},
		},
		{
			Name:        "migrate_roles_plan",
			Description: "Convert MySQL/SQL Server/Oracle GRANT scripts into PostgreSQL RBAC SQL + Cloud SQL IAM user bindings with least-privilege findings.",
			InputSchema: map[string]any{"type": "object", "required": []string{"grants_sql", "source_engine"}, "properties": map[string]any{"grants_sql": map[string]any{"type": "string"}, "source_engine": map[string]any{"type": "string"}, "iam_domain": map[string]any{"type": "string"}}},
		},
		{
			Name:        "impact_simulate",
			Description: "Simulate PostgreSQL/Cloud SQL disk footprint, WAL MB/s rate, XID wraparound risk, PITR archive & Immutable Backup Vault cost.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"rows": map[string]any{"type": "integer"}, "avg_row_bytes": map[string]any{"type": "integer"}, "indexes": map[string]any{"type": "integer"}, "mode": map[string]any{"type": "string"}}},
		},
		{
			Name:        "vector_benchmark",
			Description: "Benchmark clustered pgvector/AlloyDB ScaNN Recall@K vs p99 latency and generate zero-downtime CONCURRENTLY vector index DDL.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"dims": map[string]any{"type": "integer"}, "rows": map[string]any{"type": "integer"}, "index_type": map[string]any{"type": "string"}}},
		},
		{
			Name:        "verify_deep",
			Description: "Run read-only row-by-row PK SHA-256 hash diffing between two databases to detect missing, extra, or drifted rows.",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "target"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "target": map[string]any{"type": "string"}, "repair": map[string]any{"type": "boolean"}}},
		},
		{
			Name:        "get_schema_context",
			Description: "Progressively compile only the query-relevant tables + 1-hop FK neighbors strictly within an LLM token budget (prevents context overload).",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "query"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "query": map[string]any{"type": "string"}, "token_budget": map[string]any{"type": "integer"}}},
		},
		{
			Name:        "sandbox_snapshot",
			Description: "Take a named pre-action checkpoint of a sandbox database before agent edits or migrations.",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "name"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "store_dir": map[string]any{"type": "string"}}},
		},
		{
			Name:        "sandbox_diff",
			Description: "Return compact schema & row-level deltas between a saved sandbox snapshot and the live database (DLP-scrubbed).",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "name"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "store_dir": map[string]any{"type": "string"}}},
		},
		{
			Name:        "sandbox_restore",
			Description: "One-call rollback of a sandbox database back to a previously saved snapshot (requires --allow-writes).",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "name"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "store_dir": map[string]any{"type": "string"}}},
		},
		{
			Name:        "eval_migration",
			Description: "Evaluate up.sql + down.sql for PostgreSQL lock hazards and byte-for-byte reversibility in a sandbox DB.",
			InputSchema: map[string]any{"type": "object", "required": []string{"source", "up_sql"}, "properties": map[string]any{"source": map[string]any{"type": "string"}, "up_sql": map[string]any{"type": "string"}, "down_sql": map[string]any{"type": "string"}}},
		},
		{
			Name:        "gcp_doctor",
			Description: "Audit Terraform (.tf/.tfstate) and Cloud Run YAML manifests for plaintext Cloud SQL secrets, CMEK IAM traps, and VPC misconfigs.",
			InputSchema: map[string]any{"type": "object", "required": []string{"dir"}, "properties": map[string]any{"dir": map[string]any{"type": "string"}}},
		},
	}
}

func (s *Server) callTool(ctx context.Context, pol Policy, name string, args map[string]any) (any, error) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	num := func(k string, def int) int {
		if v, ok := args[k].(float64); ok {
			return int(v)
		}
		return def
	}
	bl := func(k string) bool {
		if v, ok := args[k].(bool); ok {
			return v
		}
		return false
	}

	// Confused-Deputy firewall: validate ALL source/target URIs & table references before execution!
	for _, uriKey := range []string{"source", "target"} {
		if err := pol.CheckSourceAllowed(str(uriKey)); err != nil {
			return nil, err
		}
	}
	for _, textKey := range []string{"query", "up_sql", "down_sql"} {
		if err := pol.CheckTablesAllowed(str(textKey)); err != nil {
			return nil, err
		}
	}

	switch name {
	case "preflight_audit":
		if ddl := str("ddl"); ddl != "" {
			eng, err := conn.ParseEngine(str("source_engine"))
			if err != nil {
				eng = conn.EngineMySQL
			}
			ds, err := catalog.ParseDDL(ddl, eng)
			if err != nil {
				return nil, err
			}
			return preflight.Run(ctx, preflight.Options{Engine: eng, Schema: &ds})
		}
		srcURI := str("source")
		if srcURI == "" {
			return nil, fmt.Errorf("preflight_audit requires either 'source' URI or 'ddl'")
		}
		h, err := conn.Open(ctx, srcURI, str("source_engine"), 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return preflight.Run(ctx, preflight.Options{DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database})

	case "pii_scan":
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return pii.Scan(ctx, pii.ScanOptions{DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database, SampleRows: num("sample_rows", 250)})

	case "convert_ddl":
		eng, err := conn.ParseEngine(str("source_engine"))
		if err != nil {
			return nil, err
		}
		td, err := convert.ParseTargetDialect(str("target_dialect"))
		if err != nil {
			return nil, err
		}
		ds, err := catalog.ParseDDL(str("ddl"), eng)
		if err != nil {
			return nil, err
		}
		opts := convert.DefaultOptions()
		opts.TargetDialect = td
		return convert.ToPostgres(ds, opts), nil

	case "scan_app_sql":
		return appscan.ScanDir(str("dir"), bl("emit_patch"))

	case "migrate_roles_plan":
		eng, err := conn.ParseEngine(str("source_engine"))
		if err != nil {
			return nil, err
		}
		return roles.ConvertGrants(str("grants_sql"), roles.Options{SourceEngine: eng, IAMDomain: str("iam_domain")}), nil

	case "impact_simulate":
		return impact.Simulate(impact.Input{
			Rows:         int64(num("rows", 10_000_000)),
			AvgRowBytes:  num("avg_row_bytes", 256),
			IndexCount:   num("indexes", 3),
			BulkLoadMode: str("mode"),
		}), nil

	case "vector_benchmark":
		return vector.RunBenchmark(vector.Options{
			Dims:      num("dims", 128),
			Rows:      num("rows", 500),
			IndexType: str("index_type"),
		}), nil

	case "verify_deep":
		repair := bl("repair")
		if repair && !pol.AllowWrites {
			return nil, fmt.Errorf("guardrail blocked: repair=true requires starting `csql-data mcp --allow-writes`")
		}
		sh, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer sh.Close()
		th, err := conn.Open(ctx, str("target"), "", 4)
		if err != nil {
			return nil, err
		}
		defer th.Close()
		ds, err := catalog.Introspect(ctx, sh.DB, sh.Target.Engine, sh.Target.Database)
		if err != nil {
			return nil, err
		}
		return verify.RunDeep(ctx, verify.DeepOptions{
			SourceDB: sh.DB, SourceEng: sh.Target.Engine,
			TargetDB: th.DB, TargetEng: th.Target.Engine,
			Tables: ds.Tables, ConvertOpts: convert.DefaultOptions(),
			Repair: repair,
		})

	case "get_schema_context":
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ds, err := catalog.Introspect(ctx, h.DB, h.Target.Engine, h.Target.Database)
		if err != nil {
			return nil, err
		}
		return BuildSchemaContext(ds, str("query"), num("token_budget", 1500), pol.DeniedTables), nil

	case "sandbox_snapshot":
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return sandbox.Snapshot(ctx, sandbox.SnapshotOptions{
			DB:         h.DB,
			Engine:     h.Target.Engine,
			Database:   h.Target.Database,
			SQLiteFile: h.Target.Raw,
			StoreDir:   str("store_dir"),
			Name:       str("name"),
		})

	case "sandbox_diff":
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return sandbox.Diff(ctx, h.DB, h.Target.Engine, h.Target.Database, str("store_dir"), str("name"), 20)

	case "sandbox_restore":
		if !pol.AllowWrites {
			return nil, fmt.Errorf("guardrail blocked: sandbox_restore mutates database state and requires `--allow-writes`")
		}
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return sandbox.Restore(ctx, h.DB, h.Target.Engine, str("store_dir"), str("name"), "")

	case "eval_migration":
		if !pol.AllowWrites {
			return nil, fmt.Errorf("guardrail blocked: eval_migration executes DDL against target DB and requires `--allow-writes`")
		}
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return evalmig.Run(ctx, evalmig.Options{
			DB:          h.DB,
			Engine:      h.Target.Engine,
			Database:    h.Target.Database,
			UpSQL:       str("up_sql"),
			DownSQL:     str("down_sql"),
			FailOnLocks: true,
		})

	case "gcp_doctor":
		return gcpops.RunDoctor(str("dir"))

	case "fuzz_schema":
		if !pol.AllowWrites {
			return nil, fmt.Errorf("guardrail blocked: fuzz_schema inserts rows and requires `--allow-writes`")
		}
		h, err := conn.Open(ctx, str("source"), "", 4)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return fuzzer.Run(ctx, fuzzer.Options{DB: h.DB, Engine: h.Target.Engine, Database: h.Target.Database, RowsPerTable: num("rows", 20)})

	default:
		return nil, fmt.Errorf("unknown MCP tool %q", name)
	}
}
