"""Persistent in-process RPC Python client for csql-data (zero CLI shell-out per tool call)."""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class CsqlDataPolicy:
    """Confused-Deputy firewall & inline DLP policy enforced by the warm csql-data engine."""

    allowed_sources: List[str] = dataclasses.field(default_factory=list)
    denied_tables: List[str] = dataclasses.field(default_factory=list)
    enforced_tenant_id: str = ""
    dlp_scrub_responses: bool = True
    dlp_salt: str = "csql-py-adk-v4"
    allow_writes: bool = False
    agent_id: str = "csql-data-python-adk"
    user_identity: str = ""

    def to_engine_dict(self) -> Dict[str, Any]:
        return {
            "allowedSources": self.allowed_sources,
            "deniedTables": self.denied_tables,
            "enforcedTenantId": self.enforced_tenant_id,
            "dlpScrubResponses": self.dlp_scrub_responses,
            "dlpSalt": self.dlp_salt,
            "allowWrites": self.allow_writes,
            "agentId": self.agent_id,
            "userIdentity": self.user_identity,
        }


class CsqlDataClient:
    """
    Python SDK client backed by a single warm, policy-governed `csql-data mcp` JSON-RPC bridge.
    Eliminates per-call CLI subprocess startup overhead while enforcing Confused-Deputy whitelists,
    inline PII/JSONB DLP scrubbing, and structured Cloud Logging audit trails.
    """

    def __init__(
        self,
        binary: Optional[str] = None,
        policy: Optional[CsqlDataPolicy] = None,
        audit_log: Optional[str] = None,
    ) -> None:
        self.binary = binary or os.environ.get("CSQL_DATA_BIN") or shutil.which("csql-data") or "csql-data"
        self.policy = policy or CsqlDataPolicy()
        self.audit_log = audit_log
        self._lock = threading.Lock()
        self._req_id = 0
        self._proc: Optional[subprocess.Popen[str]] = None
        self._policy_file: Optional[str] = None

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc

        fd, policy_path = tempfile.mkstemp(prefix="csql-adk-policy-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.policy.to_engine_dict(), f)
        self._policy_file = policy_path

        cmd = [self.binary, "mcp", "--policy", policy_path]
        if self.policy.allow_writes:
            cmd.append("--allow-writes")
        if self.audit_log:
            cmd.extend(["--audit-log", self.audit_log])

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        # Perform MCP initialize handshake once
        self._rpc("initialize", {})
        return self._proc

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdout is None:
            raise RuntimeError("csql-data bridge process is not running")
        self._req_id += 1
        req: Dict[str, Any] = {"jsonrpc": "2.0", "id": self._req_id, "method": method}
        if params is not None:
            req["params"] = params
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"csql-data engine exited unexpectedly: {stderr.strip()}")
        resp = json.loads(line)
        if "error" in resp and resp["error"]:
            raise RuntimeError(f"RPC error {resp['error'].get('code')}: {resp['error'].get('message')}")
        return resp.get("result", {})

    def list_tools(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._ensure_started()
            res = self._rpc("tools/list")
            return list(res.get("tools", []))

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._ensure_started()
            res = self._rpc("tools/call", {"name": name, "arguments": arguments})
            content = res.get("content", [])
            text = content[0].get("text", "") if content else ""
            if res.get("isError"):
                raise PermissionError(text) if ("blocked" in text.lower()) else RuntimeError(text)
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {"raw": text}

    # --- High-Level Pythonic SDK Methods ---

    def preflight_audit(
        self,
        source: str = "",
        ddl: str = "",
        source_engine: str = "mysql",
    ) -> Dict[str, Any]:
        """Run DMS & PostgreSQL pre-flight readiness checks and return score, blockers & Fix-It SQL."""
        return self.call_tool(
            "preflight_audit",
            {"source": source, "ddl": ddl, "source_engine": source_engine},
        )

    def convert_ddl(
        self,
        ddl: str,
        source_engine: str = "mysql",
        target_dialect: str = "postgres",
    ) -> Dict[str, Any]:
        """Convert MySQL, SQL Server, or Oracle DDL into 2-phase PostgreSQL/AlloyDB/Spanner-PG DDL."""
        return self.call_tool(
            "convert_ddl",
            {"ddl": ddl, "source_engine": source_engine, "target_dialect": target_dialect},
        )

    def pii_scan(self, source: str, sample_rows: int = 250) -> Dict[str, Any]:
        """Scan flat columns & nested JSON/JSONB payloads for PII/PCI/HIPAA and emit pii-policy.yaml."""
        return self.call_tool("pii_scan", {"source": source, "sample_rows": sample_rows})

    def get_schema_context(
        self, source: str, query: str, token_budget: int = 1500
    ) -> Dict[str, Any]:
        """Compile only query-relevant tables + 1-hop FK neighbors strictly within an LLM token budget."""
        return self.call_tool(
            "get_schema_context",
            {"source": source, "query": query, "token_budget": token_budget},
        )

    def sandbox_snapshot(
        self, source: str, name: str, store_dir: str = ".csql-sandboxes"
    ) -> Dict[str, Any]:
        """Capture a named pre-action checkpoint of a sandbox database before edits or migrations."""
        return self.call_tool(
            "sandbox_snapshot",
            {"source": source, "name": name, "store_dir": store_dir},
        )

    def sandbox_diff(
        self, source: str, name: str, store_dir: str = ".csql-sandboxes"
    ) -> Dict[str, Any]:
        """Compute compact, DLP-scrubbed schema & row-level deltas vs a saved sandbox snapshot."""
        return self.call_tool(
            "sandbox_diff",
            {"source": source, "name": name, "store_dir": store_dir},
        )

    def sandbox_restore(
        self, source: str, name: str, store_dir: str = ".csql-sandboxes"
    ) -> Dict[str, Any]:
        """One-call rollback of a sandbox database back to a saved snapshot (requires allow_writes=True)."""
        return self.call_tool(
            "sandbox_restore",
            {"source": source, "name": name, "store_dir": store_dir},
        )

    def eval_migration(
        self, source: str, up_sql: str, down_sql: str = ""
    ) -> Dict[str, Any]:
        """Evaluate up.sql + down.sql for PG AccessExclusiveLock hazards & byte-for-byte reversibility."""
        return self.call_tool(
            "eval_migration",
            {"source": source, "up_sql": up_sql, "down_sql": down_sql},
        )

    def impact_simulate(
        self,
        rows: int = 10_000_000,
        avg_row_bytes: int = 256,
        indexes: int = 3,
        mode: str = "copy_logged",
    ) -> Dict[str, Any]:
        """Simulate Cloud SQL disk bloat, WAL MB/s, XID wraparound risk, PITR & Immutable Vault cost."""
        return self.call_tool(
            "impact_simulate",
            {"rows": rows, "avg_row_bytes": avg_row_bytes, "indexes": indexes, "mode": mode},
        )

    def vector_benchmark(
        self, dims: int = 768, rows: int = 2000, index_type: str = "hnsw"
    ) -> Dict[str, Any]:
        """Benchmark clustered pgvector/AlloyDB ScaNN Recall@K, p99 latency & CONCURRENTLY DDL."""
        return self.call_tool(
            "vector_benchmark",
            {"dims": dims, "rows": rows, "index_type": index_type},
        )

    def cloud_doctor(self, directory: str) -> Dict[str, Any]:
        """Audit GCP Cloud SQL, AWS RDS, and Azure SQL Terraform & Cloud Run YAML for posture traps."""
        return self.call_tool("gcp_doctor", {"dir": directory})

    def scan_app_sql(self, directory: str, emit_patch: bool = True) -> Dict[str, Any]:
        """Scan an app repository for MySQL/T-SQL/Oracle SQL idioms and emit PostgreSQL rewrite diffs."""
        return self.call_tool("scan_app_sql", {"dir": directory, "emit_patch": emit_patch})

    def migrate_roles(
        self, grants_sql: str, source_engine: str = "mysql", iam_domain: str = ""
    ) -> Dict[str, Any]:
        """Convert MySQL/SQL Server/Oracle GRANTs into PostgreSQL RBAC SQL + Cloud SQL IAM commands."""
        return self.call_tool(
            "migrate_roles_plan",
            {"grants_sql": grants_sql, "source_engine": source_engine, "iam_domain": iam_domain},
        )

    def dr_drill(
        self, archive: str, rto_sla_sec: float = 300.0, rpo_sla_min: float = 1440.0
    ) -> Dict[str, Any]:
        """Run an automated DR restore drill with SHA-256 tamper verification & RTO/RPO compliance certificate."""
        return self.call_tool(
            "dr_drill",
            {"archive": archive, "rto_sla_sec": rto_sla_sec, "rpo_sla_min": rpo_sla_min},
        )

    def redis_audit(
        self, source: str, pattern: str = "*", big_key_bytes: int = 10240
    ) -> Dict[str, Any]:
        """Audit Redis/Valkey (Memorystore, ElastiCache, Azure Cache) for Big Keys, missing TTLs & cached PII."""
        return self.call_tool(
            "redis_audit",
            {"source": source, "pattern": pattern, "big_key_bytes": big_key_bytes},
        )

    def nosql_convert(
        self, payload: str, table: str, format: str = "auto", mode: str = "jsonb"
    ) -> Dict[str, Any]:
        """Infer schema & emit PostgreSQL JSONB (+ GIN) or normalized DDL from MongoDB or DynamoDB JSON."""
        return self.call_tool(
            "nosql_convert",
            {"payload": payload, "table": table, "format": format, "mode": mode},
        )

    def fuzz_schema(self, source: str, rows: int = 20) -> Dict[str, Any]:
        """Inject deterministic adversarial boundary rows into a sandbox DB (requires allow_writes=True)."""
        return self.call_tool("fuzz_schema", {"source": source, "rows": rows})

    def subset_masked(
        self, source: str, out: str, percent: float = 10.0, mask_pii: bool = True
    ) -> Dict[str, Any]:
        """Extract an FK-consistent percentage slice with flat + JSONB PII masking to disk/gs/s3/az."""
        return self.call_tool(
            "subset_masked",
            {"source": source, "out": out, "percent": percent, "mask_pii": mask_pii},
        )

    def generate_dossier(
        self,
        title: str = "Cloud SQL Migration Readiness & Compliance Dossier",
        source: str = "",
        app_dir: str = "",
        infra_dir: str = "",
        out_dir: str = "",
    ) -> Dict[str, Any]:
        """Generate a unified Executive Migration Readiness & Compliance Dossier (HTML + JSON)."""
        return self.call_tool(
            "generate_dossier",
            {"title": title, "source": source, "app_dir": app_dir, "infra_dir": infra_dir, "out_dir": out_dir},
        )

    def cloud_cp(
        self,
        source_uri: str,
        target_uri: str,
        mask_pii: bool = False,
        sanitize: bool = False,
        to_parquet: bool = False,
    ) -> Dict[str, Any]:
        """Stream objects across s3://, gs://, az:// & local disk with SHA-256 and optional transforms."""
        return self.call_tool(
            "cloud_cp",
            {"from": source_uri, "to": target_uri, "mask_pii": mask_pii, "sanitize": sanitize, "to_parquet": to_parquet},
        )

    def ai_fix_migration(
        self,
        source: str,
        up_sql: str,
        down_sql: str = "",
        provider: str = "heuristic",
        max_attempts: int = 3,
    ) -> Dict[str, Any]:
        """Auto-repair failing or lock-hazardous SQL migrations and verify inside eval-migration sandbox."""
        return self.call_tool(
            "ai_fix_migration",
            {"source": source, "up_sql": up_sql, "down_sql": down_sql, "provider": provider, "max_attempts": max_attempts},
        )

    def pipeline_run(
        self,
        spec_yaml: str,
        dry_run: bool = False,
        resume: bool = False,
        checkpoint_file: str = "",
    ) -> Dict[str, Any]:
        """Execute a declarative YAML/JSON migration pipeline DAG with resume & automatic rollback."""
        return self.call_tool(
            "pipeline_run",
            {"spec_yaml": spec_yaml, "dry_run": dry_run, "resume": resume, "checkpoint_file": checkpoint_file},
        )

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    if self._proc.stdin:
                        self._proc.stdin.close()
                    if self._proc.stdout:
                        self._proc.stdout.close()
                    if self._proc.stderr:
                        self._proc.stderr.close()
                    self._proc.wait(timeout=3)
                except Exception:
                    self._proc.kill()
                self._proc = None
            if self._policy_file and os.path.exists(self._policy_file):
                try:
                    os.remove(self._policy_file)
                except OSError:
                    pass
                self._policy_file = None

    def __enter__(self) -> "CsqlDataClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
