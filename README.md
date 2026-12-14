# csql-data — 1TB Cloud SQL Data Engine, GCS Portable Bundles, Dummy Load-Test Generator & MySQL/SQL Server → PostgreSQL Converter

**Single-binary Go data engineering toolkit (`v0.2.0`) embedding `cloud-sql-go-connector` (mTLS 1.3 + IAM AuthN), Google Cloud Storage resumable streaming (`gs://`), and native `pgx/v5`, `go-sql-driver/mysql`, `go-mssqldb`, and pure-Go `modernc.org/sqlite` drivers.**

> 🎬 **Watch the Narrated Explainer Video (720p MP4):** [`docs/csql-data-explainer.mp4`](docs/csql-data-explainer.mp4) · **Interactive Docs Portal:** [`docs/index.html`](docs/index.html)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)

---

## Why `csql-data`?

Porting **1 TB of MySQL or SQL Server into Cloud SQL PostgreSQL** and load-testing target throughput share ~75% of the same data-plane infrastructure (3-engine drivers, canonical FK-ordered schema graph, lock-free keyset sharding, dual token-bucket throttling, resumable GCS streaming, and SHA-256 verification). `csql-data` unifies all of it into **one zero-dependency static binary**:

1. **Exhaustive Key, Index & Cross-Engine Type Conversion (`convert`, `assess`, `migrate`, `verify`)**
   - **Automatic FK Type Alignment:** When a parent PK is promoted (e.g., MySQL `INT UNSIGNED` → `BIGINT` or `BIGINT UNSIGNED` → `NUMERIC(20,0)`), referencing child FK columns are automatically aligned so PostgreSQL never rejects the foreign key!
   - **SQL Server Key & Index Fidelity:** Preserves SQL Server single-`NULL` uniqueness using PG 15+ `UNIQUE NULLS NOT DISTINCT`, translates covering `INCLUDE (...)` & filtered `WHERE (...)` indexes natively, maps `IDENTITY(seed, step)`, `UNIQUEIDENTIFIER`/`NEWID()`, `MONEY` → `NUMERIC(19,4)`, `NVARCHAR(MAX)`, `DATETIMEOFFSET`, `ROWVERSION`, and `[dbo]` → `public`.
   - **MySQL Edge-Case Fidelity:** Handles `TINYINT(1)` → `BOOLEAN`, `ENUM` → native `CREATE TYPE ... AS ENUM`, `JSON` → `JSONB`, `BINARY(16)` → `UUID` (`--binary16-as-uuid`), prefix indexes `KEY (email(20))` → `((LEFT(email, 20)))`, `FULLTEXT` → `GIN to_tsvector`, `SPATIAL` → `GIST`, `GENERATED ALWAYS AS (...) VIRTUAL/STORED`, `ON UPDATE CURRENT_TIMESTAMP` → PG trigger, and live zero-date (`0000-00-00` → `NULL`) + NUL-byte (`\x00`) sanitization.
   - **63-Byte PG Identifier Safety & Heap-Table Guard:** Deterministically hashes identifiers >63 bytes (`<prefix>_<sha256_8>`) to prevent silent PostgreSQL truncation collisions and flags PK-less heap tables in the 0–100 readiness assessment.

2. **Engine-Independent Portable Format (`csdp/v1`) + Native GCS (`gs://`) for 1TB+ Porting (`pack`, `unpack`)**
   - **`csql-data pack`** partitions huge tables via lock-free integer PK ranges (`WHERE id >= start AND id <= end` — zero `OFFSET` scan degradation!) into compressed `.jsonl.gz` shards + `manifest.json` + per-shard SHA-256 hashes, streaming 16 MiB resumable chunks directly to **Google Cloud Storage (`gs://bucket/prefix`)** or local disk.
   - **`csql-data unpack`** loads portable bundles from GCS or local disk into PostgreSQL (applying 2-phase Pre-Data / Post-Data DDL + sequences + value sanitization) or any other engine, verifying every shard's SHA-256 hash and supporting per-shard crash-safe `--resume`!

3. **Instant Randomized Dummy Data & Target-Size / Target-TPS Load Testing (`dummy`, `seed`, `load`)**
   - **`csql-data dummy`** ships built-in multi-table presets (`ecommerce`, `fintech`, `saas`, `iot`) plus custom `--columns id:bigint,email:varchar,amount:numeric,payload:json` to create tables & populate realistic skewed data into Postgres, MySQL, SQL Server, SQLite, local files, or **GCS (`gs://`)**.
   - **`csql-data seed --size 10GB --tps 25000 --rate 50MB/s`** & **`csql-data load --tps 2000 --duration 5m`** provide exact storage sizing, dual token-bucket pacing, and `p50`/`p90`/`p95`/`p99` latency percentiles.

4. **Streaming Export/Import to Local Disk or GCS (`export`, `import`) & Ecosystem Tooling (`tools`)**
   - `export` and `import` transparently support `gs://bucket/prefix` URIs alongside local files (`csv`, `jsonl`, `sql` + `.gz`).
   - `csql-data tools` detects installed complementary engines (`pgloader`, `mydumper`, `pg_dump`, `gcloud`, `gsutil`) and emits tuned `--emit-pgloader` scripts for hybrid workflows.

---

## Command Reference (13 Commands)

| Command | Purpose |
| :--- | :--- |
| **`csql-data convert`** | Convert MySQL, SQL Server, or SQLite schemas (offline file or live DB) into 2-phase PostgreSQL DDL (`01_pre_data.sql`, `02_post_data.sql`, `03_sequences.sql`, `04_views.sql`) + Assessment Report. |
| **`csql-data assess`** | Generate a 0–100 migration readiness score, caveat list, FK load order, and remediation checklist. |
| **`csql-data migrate`** | End-to-end 5-stage live MySQL / SQL Server → PostgreSQL migration with throttling, sanitization & verification. |
| **`csql-data pack`** | Export ANY engine into an engine-independent `csdp/v1` sharded bundle (local disk or `gs://` GCS) using lock-free PK keyset sharding. |
| **`csql-data unpack`** | Load a `csdp/v1` bundle (local disk or `gs://` GCS) into PostgreSQL or any engine with automatic DDL, SHA-256 verification & `--resume`. |
| **`csql-data verify`** | Verify exact row-count parity between source MySQL/SQL Server and target PostgreSQL. |
| **`csql-data dummy`** | Instantly create schemas & randomized realistic dummy data (`ecommerce`, `fintech`, `saas`, `iot` or `--columns`) into any DB, local dir, or `gs://`. |
| **`csql-data seed`** | Generate FK-ordered synthetic data targeting exact `--size` (e.g. `10GB`) & `--tps` / `--rate` (`--dry-run` supported). |
| **`csql-data load`** | Sustained OLTP throughput load tester (`--tps`, `--duration`, `--read-ratio`) with `p50`/`p95`/`p99` latencies. |
| **`csql-data export`** | Parallel streaming export (`csv`, `jsonl`, `sql` + `.gz`) to local disk or `gs://` GCS with checkpoints. |
| **`csql-data import`** | Parallel streaming import (`csv`, `jsonl` + `.gz`) from local disk or `gs://` GCS with rate limiting. |
| **`csql-data tools`** | Detect complementary OSS tools (`pgloader`, `mydumper`, `pg_dump`, `gcloud`) & generate tuned `pgloader` configs. |
| **`csql-data version`** | Print version and build metadata. |

---

## Quick Start

```bash
# Install from source (Go 1.25+)
go install github.com/aBITnav/csql-data/cmd/csql-data@latest

# 1. Verify the entire pipeline locally in 2 seconds using embedded pure-Go SQLite:
csql-data dummy  --preset ecommerce --rows 2000 --target sqlite://src.db --create-tables
csql-data pack   --source sqlite://src.db --out ./portable-bundle --shard-rows 500
csql-data unpack --from ./portable-bundle --target sqlite://dst.db

# 2. Port 1TB MySQL -> GCS -> Cloud SQL PostgreSQL with keyset sharding & crash-safe resume:
csql-data pack --source "mysql://reader:pw@10.0.1.20:3306/prod" \
  --out gs://my-mig-bucket/prod-bundle --shard-rows 250000 --concurrency 16 --rate 100MB/s
csql-data unpack --from gs://my-mig-bucket/prod-bundle \
  --target "cloudsql://postgres:pw@my-proj:us-central1:prod-pg/prod?engine=postgres" --resume

# 3. Convert SQL Server schema preserving UNIQUE NULLS NOT DISTINCT, INCLUDE & filtered indexes:
csql-data convert --source-engine sqlserver --from-file erp_mssql.sql --out-dir ./pg-ddl

# 4. Load-test Cloud SQL PostgreSQL with 10GB dummy data at 25,000 rows/sec:
csql-data dummy --preset fintech --size 10GB --tps 25000 --rate 50MB/s \
  --target "cloudsql://app@my-proj:us-central1:load-pg/app?engine=postgres&iam=true" --create-tables
```

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** — Zero-config Cloud SQL CLI, 4-layer guardrailed MCP server, DBA observability, migration linter & ephemeral branching.
- **[`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge)** — Serverless HTTP Data API & Edge Driver for Cloud SQL.
- **[`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector)** — Native async Rust mTLS 1.3 + IAM connector crate.

## License

MIT — see [LICENSE](LICENSE).
