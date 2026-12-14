# csql-data — Multi-Cloud Data Engine, Google ADK SDK (Go & Python) & Agentic Migration Platform

**Single-binary zero-CGO Go platform (`v5.0.0`, 43 commands) + importable Go & Python Google ADK SDKs (22 tools) + DLP-scrubbed MCP server (23 tools) + async A2A runtime for Google Cloud SQL (mTLS 1.3 + IAM AuthN), AWS RDS/Aurora (SigV4 IAM + bounded-RAM `s3://` Multipart), Azure SQL (Entra ID + `az://` Put Block), live pure-Go Oracle (`oracle://`), Redis/Valkey (`redis://`/`rediss://`), and NoSQL (`MongoDB`/`DocumentDB`/`DynamoDB` → PostgreSQL `JSONB`).**

> 🌐 **Live Interactive Docs Portal:** [https://abitnav.github.io/csql-data/](https://abitnav.github.io/csql-data/) · 🎬 **Narrated Explainer Video (720p MP4):** [`docs/csql-data-explainer.mp4`](docs/csql-data-explainer.mp4) · 🐳 **Distroless Docker & GoReleaser Ready** (`Dockerfile`, `.goreleaser.yaml`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)

---

## Why `csql-data`? (GB to Multi-TB — Zero Hard Size Limits)

Whether you are seeding a **50 MB local SQLite CI fixture**, anonymizing a **50 GB staging slice**, or porting a **multi-terabyte MySQL or SQL Server cluster into Cloud SQL PostgreSQL, AlloyDB, or Cloud Spanner PG**, `csql-data` eliminates brittle glue scripts by combining the entire data lifecycle into **one zero-dependency static Go binary**:

- **No Full-Table Buffering / No Hard Size Caps:** Arbitrary `int64` size targets (`KB` → `TB`+) stream batch-by-batch through bounded memory, lock-free PK/UUID/composite keyset sharding, and 16 MiB resumable Google Cloud Storage chunks.
- **Exhaustive Cross-Engine Key, Index, Routine & Dialect Conversion:** Handles the exact MySQL & SQL Server → PostgreSQL edge cases that break production migrations — including **automatic FK type alignment** when unsigned PKs promote, SQL Server **`UNIQUE NULLS NOT DISTINCT`**, covering `INCLUDE` & filtered `WHERE` indexes, MySQL prefix indexes `LEFT(col, N)`, `BINARY(16)` → `UUID`, **PL/pgSQL stored-procedure transpilation** (`05_routines.sql`), 63-byte PG name hashing, and **`--target-dialect postgres|alloydb|spanner-pg`**!
- **Near-Zero-Downtime Cutover Suite:** Combine `pack`/`unpack` (`gs://` portable `csdp/v1` shards) + **`sync`** (incremental CDC watermark upserts) + **`replay`** (MySQL/T-SQL shadow query replay w/ p99 comparison) + **`verify --deep --repair`** (row-by-row SHA-256 hash diffing & automatic drift repair).
- **Privacy-Safe Subsetting, Parquet & Traffic-Shaped Load Testing:** Extract referentially-intact 5% prod slices with deterministic PII anonymization (`subset --mask-pii`), stream **Apache Parquet** straight to GCS for BigQuery/DuckDB/Spark (`--format parquet`), and run realistic `steady|ramp|burst|soak|contention` OLTP benchmarks (`dummy`, `seed`, `load`).

---

## Who Uses `csql-data`? (7 Real-World Use Cases)

| Persona / Team | Real-World Challenge | `csql-data` Workflow |
| :--- | :--- | :--- |
| **1. Enterprise SQL Server → PG Exit Teams** | High SQL Server licensing costs; migrations fail on `UNIQUE` NULLs, `IDENTITY`, `MONEY`, `INCLUDE` indexes & T-SQL procs. | `assess` → `convert --target-dialect postgres\|alloydb\|spanner-pg` → `pack` to `gs://` → `unpack` → `replay` → `verify --deep --repair` |
| **2. Startups Porting Multi-TB MySQL → Cloud SQL PG** | Need `JSONB`, `pgvector`, and partial indexes without melting prod MySQL or crashing on `INT UNSIGNED` FKs & zero-dates. | `pack --shard-rows 250000 --rate 100MB/s` → `unpack --resume` → `sync --continuous` → `verify --deep` |
| **3. Cloud SQL / SRE / Performance Engineers** | Need to benchmark instance tiers, IOPS, read replicas & lock contention before peak events without real PII. | `dummy --preset ecommerce --size 50GB --tps 30000 --skew 1.2` → `load --profile burst --tps 3000` |
| **4. Platform & DevEx Teams (Safe Staging)** | Production DBs are too huge (1 TB+) and contain raw PII; empty dev DBs hide slow queries. | `subset --percent 5 --mask-pii --out gs://staging-seeds/` → `unpack` into ephemeral staging branches |
| **5. Data & Analytics Engineers (BigQuery / DuckDB)** | Need cold, engine-independent archives & Parquet drops in GCS without standing up Spark/Dataflow clusters. | `export --format parquet --out-dir gs://lakehouse/orders/` or `pack --out gs://archive/fy2026/` |
| **6. AI / Agentic Coding Teams** | Agents need deterministic local DBs & JSON-enveloped tools to write/test migrations safely. | `dummy --preset fintech --rows 5000 --target sqlite://dev.db --agent` + `convert --agent` |
| **7. QA & CI/CD Pipeline Engineers** | Flaky integration tests on 10-row mocks; need deterministic fixtures and automated p99 regression gates. | `dummy --seed 42 --target sqlite://ci.db` + `replay --log-file ./critical-queries.jsonl --agent` |

---

## Complete Command Reference (43 Commands)

### v5.0.0 — Declarative DAG Pipelines, AI Auto-Repair, Multi-Cloud Streaming Copy, Executive Dossier, Drift Watch & Web Console
| Command / Capability | Purpose |
| :--- | :--- |
| **`csql-data pipeline`** | `validate \| plan \| run` — Declarative YAML/JSON migration DAG orchestrator with Kahn topological resolution, durable `--resume` checkpoints, and automatic `sandbox.Restore` rollback on failure. |
| **`csql-data ai-fix`** | Sandbox-verified SQL migration auto-repair loop using Gemini (`--provider gemini`, 429 backoff) or zero-cost offline deterministic heuristics (`--provider heuristic`), accepting rewrites ONLY when proven reversible and lock-safe by `eval-migration`. |
| **`csql-data cp`** | Direct streaming multi-cloud copier (`s3://` ↔ `gs://` ↔ `az://` ↔ local) using bounded-RAM S3 Multipart & Azure Put Block with SHA-256 verification and in-transit `--mask-pii`, `--sanitize`, and `--to-parquet`. |
| **`csql-data report`** | Unified Executive Migration Readiness & Compliance Dossier combining `preflight` + `assess` + `pii-scan` + `scan-app` + `cloud-doctor` + `impact-sim` into one weighted 0–100 score + standalone HTML & JSON artifacts. |
| **`csql-data drift-watch`** | Continuous dual-write drift monitor polling `verify --deep`, serving Prometheus `/metrics` & `/status`, firing JSON webhook alerts on divergence, and self-healing drift with `--auto-repair`. |
| **`csql-data ui`** | Zero-dependency embedded (`//go:embed`) Material/Glass Web Control Console (`localhost:8080`) with WAL/cost simulation, live FK schema explorer, PII heatmap, Cloud Doctor, and 1-click Sandbox Snapshot/Diff/Rollback. |
| **Go & Python ADK + MCP Parity** | **22 typed tools** in both Go (`pkg/adk`, official `google.golang.org/adk`) and Python (`sdk/python/csql_data_adk`) + **23 tools** in `csql-data mcp`, plus multi-stage distroless `Dockerfile` & `.goreleaser.yaml`. |

### v4.0.0 — Multi-Cloud Storage (`gs://`, `s3://`, `az://`), Passwordless Cloud Auth, Live Oracle, Redis/Valkey & NoSQL
| Command / Capability | Purpose |
| :--- | :--- |
| **`csql-data redis`** | `load \| audit \| migrate \| archive \| restore \| cache-warm` — Pure-Go RESP2/3 Redis/Valkey suite for **GCP Memorystore, AWS ElastiCache & Azure Cache**: Zipfian load gen, big-key/no-TTL/cached-PII audit, live cross-cloud migration preserving types & TTLs, gzipped SHA-256 archives on `gs://`/`s3://`/`az://`, and direct SQL → Redis cache warming. |
| **`csql-data nosql`** | Auto-detects & unwraps **MongoDB / AWS DocumentDB Extended JSON** (`$oid`, `$date`, `$numberDecimal`), **AWS DynamoDB S3/CLI JSON** (`S`, `N`, `M`, `L`, `BOOL`), and Firestore NDJSON → generates PostgreSQL **`JSONB` + `GIN (doc jsonb_path_ops)`** or **`--mode normalized`** DDL and streams PII-masked imports. |
| **Multi-Cloud Storage (`gs://`, `s3://`, `az://`)** | Every command (`pack`, `unpack`, `export`, `import`, `subset`, `lakehouse`, `preview`, `dr-drill`, `redis archive`) natively reads/writes **GCS (`gs://`)**, **AWS S3 / R2 / MinIO (`s3://`, SigV4)**, and **Azure Blob (`az://` / `azblob://`)**. |
| **Multi-Cloud Auth + Live Oracle** | Native **GCP Cloud SQL IAM** (`cloudsql://...?iam=true`), **AWS RDS/Aurora SigV4 IAM Auth** (`rds://...` / `?aws_iam=true`), **Azure Entra ID IMDS/SP Auth** (`azuresql://...` / `?azure_ad=true`), **live pure-Go Oracle (`oracle://`)**, and multi-cloud **`cloud-doctor`** Terraform auditing. |

### Bundle 4 (v3.0.0) — Agentic Safety, Sandbox Rollback, DLP MCP Firewall, Eval & Async A2A
| Command | Purpose |
| :--- | :--- |
| **`csql-data sandbox`** | `snapshot \| diff \| restore \| list` — Pre-action DB checkpoints (atomic SQLite file swap + transactional cross-engine replay) and compact token-efficient schema/row deltas for AI coding agents. |
| **`csql-data mcp`** | Policy-governed, **Confused-Deputy-protected** MCP JSON-RPC 2.0 stdio server (**23 tools**) with `--policy` (`allowedSources`, `deniedTables`, `enforcedTenantId`), **inline DLP PII/JSONB response scrubbing**, progressive token-budgeted `get_schema_context`, and Cloud Logging `--audit-log`. |
| **`csql-data eval-migration`** | 5-stage migration safety harness: baseline hash → PostgreSQL `AccessExclusiveLock` hazard lint → `up.sql` + SQL assertions → `down.sql` → deep byte-for-byte reversibility verification. |
| **`csql-data fuzz`** | Deterministic schema-aware adversarial boundary-value fuzzer (`NULL`s, empty strings, UTF-8 emojis/CJK/RTL, SQL metacharacters, leap days, `INT32/64` limits) preserving FKs & reporting `CHECK`/`UNIQUE` rejections. |
| **`csql-data serve-a2a`** | Google **Agent2Agent (A2A)** async HTTP server (`/.well-known/agent.json`, JSON-RPC `/a2a` `tasks/send|get|cancel`, SSE `/a2a/tasks/{id}/events`, Prometheus `/metrics`, `/healthz`). |

### Bundle 5 (v3.0.0) — GCP Platform DevEx: PR Preview Branching, BigLake Iceberg & IaC Doctor
| Command | Purpose |
| :--- | :--- |
| **`csql-data preview`** | `up \| down \| list \| emit-ci` — Sub-minute ephemeral PR preview branching on shared Cloud SQL (isolated per-PR schemas at ~$0 idle cost) or local SQLite hydrated from anonymized golden `gs://` bundles + GitHub Actions / Cloud Build YAML generator. |
| **`csql-data lakehouse`** | Direct Cloud SQL → right-sized Hive-partitioned **Apache Parquet + Apache Iceberg v2 metadata** (`v1.metadata.json` + manifests) on `gs://` + ready-to-run **BigQuery BigLake External Table DDL** (eliminates Datastream small-file explosion). |
| **`csql-data gcp-doctor`** | Static audit of Terraform (`.tf`/`.tfstate`) & Cloud Run YAML catching plaintext `google_sql_user` passwords, missing CMEK KMS service-agent bindings, unpinned `@latest` secrets, `0.0.0.0/0`, missing IAM Auth/PITR/TLS, and VPC egress traps (0–100 Posture Score). |
| **`csql-data gcp-scaffold`** | Generates **zero-password-in-state Terraform** (Private IP, `ENCRYPTED_ONLY`, IAM Auth, CMEK + KMS binding, PITR + 30d backups, deletion protection) + Direct VPC Egress **Cloud Run Job YAML** (passes `gcp-doctor` at 100/100). |

### Bundle 6 (v3.0.0) — Data Protection DR Drills & Incremental Vertex/Gemini Embeddings
| Command | Purpose |
| :--- | :--- |
| **`csql-data dr-drill`** | Automated Disaster Recovery & immutable backup restore drill: SHA-256 bit-rot/tamper check on every shard, timed isolated restore measuring **Actual RTO & RPO vs SLA**, smoke queries, auto-teardown, and **SOC2/ISO-27001 compliance certificate** (`JSON` + `Markdown`). |
| **`csql-data embed`** | Incremental **SHA-256 content-hashed embedding pipeline** (`gemini` with automatic 429 exponential backoff or `local-hash` for offline CI) into `pgvector`/SQLite — skips unchanged rows to cut embedding API spend by 90%+. |

### Bundle 1 (v2.0.0) — Zero-Failure Migration, Roles, Cutover & App Code Scanner
| Command | Purpose |
| :--- | :--- |
| **`csql-data preflight`** | DMS & PostgreSQL pre-flight readiness doctor: detects PK-less heap tables, `\x00` NUL bytes, invalid UTF-8, MySQL `0000-00-00` zero dates, >30 MB BLOBs, and `wal_level`/`binlog_format` blockers + emits runnable `fixit.sql` and `--sanitize` streaming auto-repair. |
| **`csql-data migrate-roles`** | Translates MySQL `SHOW GRANTS`, SQL Server roles/grants, and Oracle grants into idempotent PostgreSQL RBAC (`CREATE ROLE`, `GRANT`, `ALTER DEFAULT PRIVILEGES`), **Cloud SQL IAM user bindings**, and least-privilege security findings. |
| **`csql-data cutover`** | 5-stage zero-downtime cutover orchestrator: drains final CDC delta, emits source write-freeze SQL, auto-syncs all PostgreSQL sequences (`setval(max(id))`), runs deep SHA-256 verification, and generates a reverse-sync rollback plan. |
| **`csql-data scan-app`** | Walks Go/Python/TS/JS/Java/SQL repos to detect 18+ MySQL, T-SQL, and Oracle idioms (`IFNULL`, `ISNULL`, `NVL`, `LIMIT a,b`, `SELECT TOP`, `WITH (NOLOCK)`, `SYSDATE`, `ROWNUM`, `ON DUPLICATE KEY`) and emits unified PostgreSQL rewrite diffs. |

### Bundle 2 (v2.0.0) — Post-Neosync PII/JSONB Masking, Statistical Upscaling, AI Vector & MCP
| Command | Purpose |
| :--- | :--- |
| **`csql-data pii-scan`** | Scans flat columns **and nested JSON/JSONB payloads** (Luhn credit cards, SSN, email, phone, IPv4, JWTs, API keys) and generates a GDPR/HIPAA/PCI-DSS/SOC2 `pii-policy.yaml`. |
| **`csql-data upscale`** | Profiles a live DB into a **zero-PII statistical manifest** (`stats.json`) and synthesizes 10×–1000× FK-consistent rows preserving NULL ratios, numeric distributions, and Zipfian hot-key skew so PostgreSQL's query planner matches production. |
| **`csql-data vector`** | Clustered synthetic embedding generator & **Recall@K vs. p99 latency benchmark** (`hnsw`, `ivfflat`, AlloyDB `scann`) + zero-downtime `CREATE INDEX CONCURRENTLY` DDL generator. |
| **`csql-data mcp`** | Guardrailed JSON-RPC 2.0 **Model Context Protocol (MCP)** stdio server exposing 8 read-safe / dry-run-first tools (`preflight_audit`, `pii_scan`, `convert_ddl`, `scan_app_sql`, `migrate_roles_plan`, `impact_simulate`, `vector_benchmark`, `verify_deep`) for AI coding agents. |

### Bundle 3 (v2.0.0) — WAL/PITR Protection Simulator, Native CDC & Oracle Source Dialect
| Command | Purpose |
| :--- | :--- |
| **`csql-data impact-sim`** | Models PostgreSQL heap/index bloat, WAL MB/s rate (`copy_logged` vs `copy_unlogged` vs `row_by_row`), XID wraparound risk, autovacuum pressure, and **Cloud SQL PITR + Immutable Backup Vault** storage & monthly cost projections + recommended flags. |
| **`csql-data convert`** | Convert **MySQL, SQL Server, Oracle (`NUMBER`/`VARCHAR2`/`CLOB`/`RAW(16)`/`DATE`/`SYS_GUID()`/PL-SQL), or SQLite** schemas, views & routines into 2-phase DDL (`01_pre_data.sql`–`05_routines.sql`) for `--target-dialect postgres\|alloydb\|spanner-pg`. |
| **`csql-data assess`** | Generate an executive 0–100 migration readiness report (`assessment.md` / `assessment.json`) with FK load order, heap-table warnings, and remediation items. |

### Multi-TB Migration, CDC Sync, Verification & Shadow Replay
| Command | Purpose |
| :--- | :--- |
| **`csql-data migrate`** | End-to-end 5-stage live MySQL / SQL Server → PostgreSQL migration (pre-DDL, throttled sanitized load, post-DDL, sequences, verify). |
| **`csql-data pack`** | Export ANY engine into an engine-independent `csdp/v1` sharded bundle (local disk or `gs://` GCS) using lock-free PK / UUID / composite keyset sharding. |
| **`csql-data unpack`** | Load a `csdp/v1` bundle (local disk or `gs://` GCS) into PostgreSQL (native `COPY` fast path) or any engine with SHA-256 verification & `--resume`. |
| **`csql-data sync`** | Incremental CDC delta sync (watermark upserts + native `pgoutput` binary logical decoding / hard-DELETE CDC event engine) for low-downtime cutover. |
| **`csql-data verify`** | Verify exact row counts OR `--deep` row-by-row SHA-256 hash diffing with optional `--repair` automatic drift healing. |
| **`csql-data replay`** | Translate & shadow-replay captured MySQL/T-SQL query logs against target PostgreSQL (`--read-only`) reporting compatibility % & p99 latency vs baseline. |

### Privacy Subsetting, Load Testing, Parquet/GCS Export & Ecosystem Tools
| Command | Purpose |
| :--- | :--- |
| **`csql-data subset`** | Extract an FK-consistent percentage slice (`--percent 5`) of production with deterministic flat **and recursive JSON/JSONB** PII anonymization (`--mask-pii`) + `--sanitize` to local disk or `gs://`. |
| **`csql-data dummy`** | Create multi-table schemas (`ecommerce`, `fintech`, `saas`, `iot` or `--columns`) & load randomized dummy data into any DB, local dir, or `gs://`. |
| **`csql-data seed`** | Generate FK-ordered synthetic data targeting exact `--size` (e.g. `10GB`, `1TB`) & `--tps` / `--rate` (`--dry-run` supported). |
| **`csql-data load`** | Sustained OLTP load tester (`--profile steady\|ramp\|burst\|soak\|contention`, `--tps`, `--duration`, `--read-ratio`) with p50/p95/p99 latencies. |
| **`csql-data export`** | Streaming parallel export (`csv`, `jsonl`, `sql`, **`parquet`** + `.gz`) to local disk or `gs://` GCS with rate limiting & checkpoints. |
| **`csql-data import`** | Streaming parallel import (`csv`, `jsonl`, **`parquet`** + `.gz`) from local disk or `gs://` GCS. |
| **`csql-data tools`** | Detect complementary OSS tools (`pgloader`, `mydumper`, `pg_dump`, `gcloud`, `gsutil`) & emit tuned `--emit-pgloader` scripts. |
| **`csql-data version`** | Print version and build metadata. |

---

## Quick Start Examples

### Option A — Import Directly into Google ADK (Go & Python) — Zero CLI Subprocesses!

**Go (`google.golang.org/adk` `tool.Toolset` + in-process SDK):**
```go
import (
    csqladk "github.com/aBITnav/csql-data/pkg/adk"
    "github.com/aBITnav/csql-data/pkg/csqldata"
    "google.golang.org/adk/model/gemini"
)

client := csqldata.New(csqldata.Config{
    Policy: csqldata.Policy{
        AllowedSources:    []string{"cloudsql://my-proj:us-central1:staging/app"},
        DeniedTables:      []string{"payroll"},
        DLPScrubResponses: true,
        AllowWrites:       true, // gated by ADK HITL RequireConfirmation!
    },
})
// Call directly in-process in Go:
pf, _ := client.Preflight(ctx, csqldata.PreflightArgs{Source: "cloudsql://..."})

// Or attach all 22 strongly-typed tools directly to a Google ADK LlmAgent:
ts, _ := csqladk.NewToolset(csqladk.Config{Client: client, RequireConfirmationForWrites: true})
dbaAgent, _ := csqladk.NewDBAAgent(csqladk.AgentConfig{Model: geminiModel, Toolset: ts})
```

**Python (`google-adk` `BaseToolset` & `LlmAgent`):**
```python
from csql_data_adk import CsqlDataToolset, create_cloudsql_agent

toolset = CsqlDataToolset(
    allowed_sources=["cloudsql://my-proj:us-central1:staging/app"],
    denied_tables=["payroll"],
    dlp_scrub=True,
    allow_writes=False,
)
agent = create_cloudsql_agent(model="gemini-2.5-flash", toolset=toolset)
```
See runnable examples in [`examples/adk-go/main.go`](examples/adk-go/main.go) and [`examples/adk-python/agent.py`](examples/adk-python/agent.py).

### Option B — Single-Binary CLI (`csql-data`)

```bash
# Install from source (Go 1.25+)
go install github.com/aBITnav/csql-data/cmd/csql-data@latest

# 1. Zero-setup end-to-end verification on embedded pure-Go SQLite:
csql-data dummy  --preset ecommerce --rows 2000 --target sqlite://prod.db --create-tables
csql-data subset --source sqlite://prod.db --percent 20 --mask-pii --out ./staging-bundle
csql-data unpack --from ./staging-bundle --target sqlite://staging.db
csql-data export --source sqlite://staging.db --out-dir ./pq-out --format parquet

# 2. Port Multi-TB SQL Server -> AlloyDB / Cloud SQL PostgreSQL via GCS + CDC + Deep Verify:
csql-data convert --source-engine sqlserver --from-file erp.sql --target-dialect alloydb --out-dir ./pg-ddl
csql-data pack    --source "sqlserver://reader:pw@10.0.1.20:1433?database=erp" --out gs://mig-bkt/erp --shard-rows 250000 --rate 100MB/s
csql-data unpack  --from gs://mig-bkt/erp --target "cloudsql://postgres:pw@proj:us-central1:pg/erp?engine=postgres" --resume
csql-data sync    --source "sqlserver://..." --target "cloudsql://..." --watermark-col updated_at --continuous
csql-data verify  --source "sqlserver://..." --target "cloudsql://..." --deep --repair
csql-data replay  --log-file ./captured_tsql.jsonl --source-engine sqlserver --target "cloudsql://..." --read-only

# 3. Flash-sale burst load test on 50GB synthetic dataset:
csql-data dummy --preset fintech --size 50GB --tps 30000 --skew 1.2 --target "cloudsql://app@proj:us-central1:load-pg/app?iam=true"
csql-data load  --target "cloudsql://app@proj:us-central1:load-pg/app?iam=true" --profile burst --tps 2500 --duration 5m
```

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** — Zero-config Cloud SQL CLI, 4-layer guardrailed MCP server, DBA observability, migration linter & ephemeral branching.
- **[`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge)** — Serverless HTTP Data API & Edge Driver for Cloud SQL.
- **[`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector)** — Native async Rust mTLS 1.3 + IAM connector crate.

## License

MIT — see [LICENSE](LICENSE).
