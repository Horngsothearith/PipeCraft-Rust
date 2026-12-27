<div align="center">

<p>
  <a href="https://pipecraft.run/">
    <img src="assets/pipecraft-logo.svg" alt="PipeCraft logo" width="88" height="88">
  </a>
</p>

# PipeCraft

**Zero-Trust Visual Data Integration Studio & Cryptographically Verified Batch Execution Platform**

Standalone 64-bit Windows Rust desktop studio (`PipeCraft-Rust.exe`), OS-confined Windows & Linux batch agents, dual-signed private artifact supply chain, and PostgreSQL 16 HA control plane.

<p>
  <strong>Website:</strong> <a href="https://pipecraft.run/">https://pipecraft.run/</a> ·
  <strong>GitHub:</strong> <a href="https://github.com/hstpark/PipeCraft-Rust">hstpark/PipeCraft-Rust</a>
</p>

![Rust Edition 2021](https://img.shields.io/badge/Rust-Edition_2021-2563EB?style=flat-square&labelColor=0F172A)
![Platforms Windows x64 and Linux x86-64](https://img.shields.io/badge/Platforms-Windows_x64_%C2%B7_Linux_x86--64-1E293B?style=flat-square&labelColor=0F172A)
![Control Ledger PostgreSQL 16 HA](https://img.shields.io/badge/Control_Ledger-PostgreSQL_16_HA-2563EB?style=flat-square&labelColor=0F172A)
![Trust Model mTLS and Dual Ed25519](https://img.shields.io/badge/Trust_Model-mTLS_%C2%B7_Dual_Ed25519-1E293B?style=flat-square&labelColor=0F172A)
![Worker Sandbox AppContainer and Landlock plus seccomp](https://img.shields.io/badge/Worker_Sandbox-AppContainer_%C2%B7_Landlock_%2B_seccomp-2563EB?style=flat-square&labelColor=0F172A)

<p>
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security--trust-model">Security &amp; Trust Model</a> ·
  <a href="#deployment-topologies">Deployment Topologies</a> ·
  <a href="#desktop-studio--data-engine">Desktop Studio &amp; Data Engine</a> ·
  <a href="#repository-layout">Repository Layout</a> ·
  <a href="#build-verification--qualification">Build, Verification &amp; Qualification</a> ·
  <a href="#documentation-index">Documentation Index</a>
</p>

</div>

---

## Overview

**PipeCraft** is a native Rust data integration platform delivering full PipeCraft Studio parity in a single standalone 64-bit Windows executable (`PipeCraft-Rust.exe`)—zero .NET runtime, zero WebView2, flat UTF-8 arena tables, and multi-core `rayon` expression evaluation—paired with a cross-platform batch execution runtime for Windows x64 and Linux x86-64.

In production, PipeCraft enforces strict separation across authoring, CI signing, independent release approval, private artifact storage, stateless scheduling, and OS-confined execution. No customer data, database credentials, signing private keys, or release packages traverse the production control plane or browser console; the control ledger records only release references, scoped identities, schedules, leases, commit permits, and audit events.

### Platform Subsystems

| Subsystem | Artifact / Module | Core Responsibilities |
| --- | --- | --- |
| **Desktop Studio** | [`crates/pipecraft-app`](crates/pipecraft-app) → `PipeCraft-Rust.exe` | GPU-accelerated `eframe` / `egui` designer (Midnight Indigo & Electric Blue theme), Transformation Flow builder, node-graph canvas, schema comparison, workspace Git, and offline **Private Git** design export. |
| **Core Data Engine** | [`crates/pipecraft-core`](crates/pipecraft-core) | Flat UTF-8 arena `Table` (zero per-cell heap allocations), streaming CSV/TSV, JSON/JSONL, XML, and Excel `.xlsx` I/O, 44 local components, native Windows ODBC + DPAPI, `Map` expression compiler, and `Reference.tsv` (571 names / 19 families). |
| **Native Batch Agent** | [`crates/pipecraft-agent`](crates/pipecraft-agent) → `pipecraft-agent` + `pipecraft-runner` | Outbound mTLS supervisor, dual Ed25519 signature verification (`ring`), immutable input snapshots, crash-safe journaled publication, OS-confined CSV runner, isolated `db-stage` PostgreSQL worker, and Windows SCM / Linux systemd service host. |
| **Control Plane & Console** | [`tools/agent-control`](tools/agent-control) · [`compose.production.yaml`](compose.production.yaml) | Stateless Python mTLS run API and scheduler (two replicas behind HAProxy TCP `:443`), PostgreSQL 16 schema v5 ledger with authority generation fencing, and named-user-only Control Center web console (`PIPECRAFT_PRODUCTION=1`). |
| **Private Registry** | [`tools/agent-control/private_registry.py`](tools/agent-control/private_registry.py) · [`compose.registry.yaml`](compose.registry.yaml) | Standalone mTLS artifact registry inside the customer network enforcing distinct `ci`, `approver`, and `agent` identities, approval revocation, blob/DB integrity scrubbing, and zero signing keys at rest. |

## Architecture

```mermaid
flowchart LR
    subgraph supply["Authoring & Supply Chain"]
        studio["PipeCraft Studio (Windows x64)"]
        git["Private Git Repository"]
        ci["Private CI (Signs release.key)"]
        approver["Independent Approver (Signs approval.key)"]
        studio -->|"Normalized design"| git
        git -->|"Reviewed commit"| ci
    end

    subgraph customer["Customer Private Network"]
        registry["Private Registry (:9444 mTLS)"]
        worker["Native Workers (Win SCM / Linux systemd)"]
        csv["CSV Runner (AppContainer / Landlock)"]
        db["DB Stage (PostgreSQL Append / Upsert)"]
        worker -->|"Isolated attempt"| csv
        worker -->|"Filtered env child"| db
    end

    subgraph controlplane["Stateless Control Plane"]
        haproxy["HAProxy (:443 TCP mTLS Pass-Through)"]
        api["Control API Replicas (:9443 / :9445 /ready)"]
        ledger["PostgreSQL 16 HA (TLS verify-full)"]
        console["Control Center (:8643 Named Users)"]
        haproxy --> api
        api <-->|"Advisory locks & permits"| ledger
        console <-->|"RBAC & audit"| ledger
    end

    ci -->|"POST signed pair (:9444 mTLS)"| registry
    approver -->|"PUT approval.json (:9444 mTLS)"| registry
    ci -->|"Release metadata only (:443 mTLS)"| haproxy
    worker -->|"Outbound poll & commit permit (:443 mTLS)"| haproxy
    worker -->|"Fetch approved digest (:9444 mTLS)"| registry
```

> [!IMPORTANT]
> **Zero-trust control plane invariant:** The production control plane has no artifact table, no registry mount, no signing private keys, and no source or destination database credentials. Every new worker attempt must fetch and independently verify its approved release and signature pair by SHA-256 digest from the private registry—even when a cached copy already exists on disk.

## Security & Trust Model

| Domain | Enforcement & Controls |
| --- | --- |
| **Dual-Signature Supply Chain** | Distinct Ed25519 keys (`ring`) for CI release signing (`release.pub`) and independent deployment approval (`approval.pub`) with strict cross-role disjointness. Zero-downtime rotation supports 1–4 concatenated 32-byte keys per role via `pipecraft-agent trust-keys`. |
| **Mutual TLS & Scoped Identity** | Outbound-only mTLS on TCP `443` with zero inbound worker dispatch. Leaf certificate SHA-256 fingerprints are pinned per identity across `(tenant, environment, pool, binding)`. Production mode (`PIPECRAFT_PRODUCTION=1`) rejects bearer tokens and bundled credentials. |
| **OS-Level Per-Attempt Confinement** | **Linux x86-64:** unprivileged Landlock (ABI 1+), x86-64 seccomp BPF allowlist, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_*`, `close_range`, and hardened systemd `Type=notify` cgroup limits (`MemoryHigh=1536M`, `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`, `TasksMax=128`, `LimitNOFILE=1024`). **Windows x64:** capability-free AppContainer per attempt, low-integrity scoped NTFS ACLs, `NT SERVICE\PipeCraftAgent` SID check, `SeChangeNotifyPrivilege` only, `SERVICE_ACCEPT_PRESHUTDOWN`, and a service-wide Job Object (`2 GiB` commit, `2` processes, `50%` CPU cap). |
| **Crash-Safe Journaled Publication** | **CSV pool (`csv-v1`):** immutable input snapshots, sealed output journaled before requesting a permit, atomic same-volume `rename_noreplace` publication, and durable local receipts. **Database pool (`db-v1`, opt-in):** staging runs in an isolated `pipecraft-agent db-stage` child process with filtered env vars (`passwordEnv` only); repeatable-read source; single-transaction target rows + `pipecraft.receipts` + `pipecraft.progress`; supports **Append rows** and **Upsert by key** (1–8 non-null unique columns across `int2`, `int4`, `int8`, `uuid`, `text`, `varchar`, `bpchar`, `date` with column-scoped `UPDATE` grants and constraint/index OID pinning). |
| **Ledger Fencing & Disaster Recovery** | PostgreSQL 16 schema v5 requires verified TLS (`sslmode=verify-full`), `synchronous_commit=on`, durable primary checks, and restricted non-superuser roles. Short advisory-locked transitions and `ledger_authority` generation fencing (`init-ledger`, `hold-dispatch`, `fence-restore`, `resume-dispatch --reconciled`) pair with offline worker reconciliation (`reconcile_inventory.py`, `backup_restore.py`). |
| **Governance, Health & SIEM Observability** | Named-user-only Control Center (`PIPECRAFT_PRODUCTION=1`) enforces HSTS, login rate limiting, a 30-minute idle timeout, RBAC, `GET /api/authority`, `POST /api/releases/revoke`, and externally managed audit policy. Active HTTP `/ready` probes run on `:9445` (HAProxy readiness on `127.0.0.1:8404/ready`), Prometheus gauges emit from `production_health.py --prometheus` and `registry_health.py --prometheus`, and opt-in SIEM JSON audit output (`PIPECRAFT_AUDIT_STDOUT=1` / `PIPECRAFT_AUDIT_LOG`) automatically redacts secrets. |

## Deployment Topologies

| Topology | Compose / Entry Point | Ledger & Registry | Console Auth & Port | Intended Use |
| --- | --- | --- | --- | --- |
| **Production Control Plane** | [`compose.production.yaml`](compose.production.yaml) + [`compose.registry.yaml`](compose.registry.yaml) + native worker services | External PostgreSQL 16 HA (`sslmode=verify-full`), standalone mTLS registry (`:9444`) | Named users only (`PIPECRAFT_PRODUCTION=1`), `127.0.0.1:8643` | Production customer workloads |
| **Self-Managed Enterprise Pilot** | [`compose.enterprise.yaml`](compose.enterprise.yaml) | Internal PostgreSQL 16, internal mTLS registry + separated CI/approver identities | Local operator token, `127.0.0.1:8543` | Single-host enterprise architecture evaluation |
| **Local SQLite Development Stack** | [`compose.yaml`](compose.yaml) | Local SQLite ledger, direct dev package transfer | Local operator token, `127.0.0.1:8443` | Local development and testing only |
| **Standalone Container Worker** | [`compose.agent.yaml`](compose.agent.yaml) + [`worker.env.example`](worker.env.example) | Connects to existing HTTPS control plane & private registry | No host ports published | Containerized Linux x86-64 worker node |

### Run the production control plane

Use [`compose.production.yaml`](compose.production.yaml) with an externally managed PostgreSQL primary/replica (verified TLS, templates and runbook in [`deploy/agent/postgres-ha/RUNBOOK.md`](deploy/agent/postgres-ha/RUNBOOK.md)), a separate [private registry](tools/agent-control/PRIVATE_REGISTRY.md) ([`compose.registry.yaml`](compose.registry.yaml)), and [native worker services](deploy/agent/README.md). It runs two stateless API replicas (`control-a`, `control-b`) behind HAProxy TCP mTLS pass-through on port `443` (with active HTTP `/ready` checks on port `9445`, Prometheus metrics, and opt-in SIEM JSON audit output) and a named-user-only Control Center console (`PIPECRAFT_PRODUCTION=1`) on `127.0.0.1:8643`.

Required environment variables before startup:

- `PIPECRAFT_AUTHORITY_ID` — 32 lowercase hex characters generated once per installation (stored separately from database backups).
- `PIPECRAFT_CONTROL_DIR` — private read-only directory containing `ledger.dsn`, `ca.pem`, `server.pem`, and `server.key` for the API replicas.
- `PIPECRAFT_CONSOLE_DIR` — private read-only directory containing `ledger.dsn`, `server.pem`, and `server.key` for the console (plus `db-ca.pem` or the referenced `sslrootcert`).
- Optional SIEM JSON audit output: set `PIPECRAFT_AUDIT_STDOUT=1` or `PIPECRAFT_AUDIT_LOG=/path/to/audit.jsonl`.

```sh
docker compose -f compose.production.yaml up -d --build --wait
```

Follow the [PostgreSQL control plane](tools/agent-control/POSTGRES.md), [database pool](deploy/agent/DATABASE.md), and [system map review](SYSTEM-MAP-REVIEW.md) guides; use [`audit_legacy.py`](tools/agent-control/audit_legacy.py), [`backup_restore.py`](tools/agent-control/backup_restore.py), and [`cutover_check.py`](tools/agent-control/cutover_check.py) for secret auditing, backups/restores, and cutover gating.

### Run the self-managed enterprise pilot

The [system map review](SYSTEM-MAP-REVIEW.md) maps the attached architecture to this workspace and lists the remaining rollout checks. Use this separate Compose project for the PostgreSQL ledger, reference-only catalog, private registry, independent signing and approval identities, and an outbound mTLS worker.

```sh
docker compose -f compose.enterprise.yaml up -d --build --wait
docker compose -f compose.enterprise.yaml exec console cat /control/operator.token
```

Open [Control Center](https://localhost:8543) with the local operator token. The synthetic `first-run` should finish with nine paid orders and three rejects. Only the pinned example has automatic approval. Starting this project leaves existing SQLite history and workers in place.

For a customer deployment, follow the [private Git export](crates/pipecraft-app/PRIVATE_EXPORT.md), [registry and approval](tools/agent-control/PRIVATE_REGISTRY.md), [PostgreSQL control plane](tools/agent-control/POSTGRES.md), and [native worker](deploy/agent/README.md) guides. The [database pool](deploy/agent/DATABASE.md) is a separate opt-in deployment.

### Run the local SQLite development stack

From the folder containing [`compose.yaml`](compose.yaml), run:

```sh
docker compose up -d --build --wait
docker compose exec console cat /control/operator.token
```

This starts a Linux x86-64 worker, a private scheduler, and a [local Control Center](https://localhost:8443).

> [!NOTE]
> Local development mode permits direct package transfers over loopback/private networks. Keep customer workloads on the private release path (`compose.production.yaml` + `compose.registry.yaml`).

See the [Docker guide](deploy/agent/docker/README.md) for the signed sample export, persistent data, and the standalone worker ([`compose.agent.yaml`](compose.agent.yaml)) that connects to an existing controller.

### Deploy native worker services

Install matched `pipecraft-agent` and `pipecraft-runner` binaries on Linux systemd ([`deploy/agent/install-linux.sh`](deploy/agent/install-linux.sh)) or Windows SCM ([`deploy/agent/install-windows.ps1`](deploy/agent/install-windows.ps1)):

- Run offline preflight checks with `--check` (Linux) or `-CheckOnly` (Windows); add `--allow-db` / `-AllowDb` only on dedicated `db-v1` database pool nodes.
- Validate stopped nodes before launch with `pipecraft-agent service-check --config <agent.json>`.
- Perform safe in-place upgrades with automatic rollback via `--upgrade` / `-Upgrade`.
- Qualify service restarts and reboots using [`deploy/agent/qualify-service.py`](deploy/agent/qualify-service.py) and rotate Ed25519 keys with `pipecraft-agent trust-keys`.

See the [native worker guide](deploy/agent/README.md) and [PostgreSQL database pool guide](deploy/agent/DATABASE.md) for provisioning steps, trust-file layout, and privilege matrices.

## Desktop Studio & Data Engine

**PipeCraft Studio** (`PipeCraft-Rust.exe`) is a standalone, GPU-accelerated `eframe` / `egui` Windows desktop application with full compatibility for existing workspace artifacts: `Workspace\Projects\*.flow.json` (v1 & v2 graphs), `Workspace\Contexts\*.ctx.txt`, DPAPI-encrypted `Workspace\Connections\*.db.json`, `Workspace\Input`, `Workspace\Output`, `Workspace\saved.txt`, `Workspace\saved-references.txt`, and `Workspace\.session` locking.

- **Visual Authoring:** Midnight Indigo & Electric Blue interface featuring an editable **Transformation flow** builder (`Source → Transform → Target`) with 8 curated sample transformations, in-place **Change source / Change transformation / Change target**, and inline **Insert transformation** on links and incoming ports. Interactive node-graph canvas provides stage badges (`01 SOURCE`, `02 TRANSFORM`, `03 TARGET`), zoom/pan, fit-to-canvas, auto-arrange, draggable Main/Reject/Lookup ports, clickable link pills, context menus, and row-count badges. Includes Palette (search, favorites, click/place), Repository sidebar, live Inspector, and virtualized Data / Rejects / Schema (color-coded drift actions) / Run log dock.
- **Database & Schema Governance:** Native Windows ODBC (`odbc32.dll`) for SQL Server, PostgreSQL, MySQL, and generic ODBC/DSN with binary-compatible Windows DPAPI (`crypt32.dll`) password encryption. Includes live target comparison (`Compare schema`), local schema history (`Workspace\Connections\Schema\*.json`), `Show error` vs `Override` policies, and transactional `VARCHAR` / `NVARCHAR` widening with collation preservation.
- **Compiled Expressions & Streaming I/O:** Flat UTF-8 arena `Table` (`Vec<u8>` + `Vec<u32>` offsets) with propagated SQL column declarations (`DbColumnSpec`), streaming CSV/TSV, JSON, JSONL, XML (`quick-xml`), and Excel `.xlsx` (`zip` + `quick-xml`), plus a compiled `Map` expression evaluator using Unicode grapheme clusters (`unicode-segmentation`), exact `Decimal` math (`rust_decimal`), and `rayon` parallel execution.
- **Workspace Git & Private Export:** Integrated Git workflow (`init`, branch switching/creation, status, history, `commit`, `pull`, `push`, automatic `.gitignore`) and offline **Private Git** design export that normalizes graphs to deterministic step keys and strips credentials, session tokens, and workspace files.
- **Keyboard Shortcuts:** `Ctrl+Shift+D` Database Connections Manager · `Ctrl+Shift+G` Workspace Git Repository · `Ctrl+Alt+K` Component Finder · `Ctrl+Shift+P` Job Context & Reusable Contexts · `Ctrl+Shift+U` Private Git Design Export (plus Map Columns Expression Editor, Open/Save Project, and Workspace Folders modals).

<details>
<summary><strong>Built-in Component Catalog (44 Local Components · 571 Reference Names) &amp; Engine Limits</strong></summary>

Embedded `Reference.tsv` indexes **571** component names across **19** families, distinguishing the **44** runnable local components below from reference-only names:

| Family | Count | Components |
| --- | --- | --- |
| **Sources** | 9 | Read file, Read Excel, Read JSON, Read XML, DB Connection, DB Input, Paste table, Sample orders, Generate rows |
| **Prepare** | 11 | Filter rows, Select columns, Rename column, Clean text, Replace text, Fill blanks, Remove duplicates, Sort rows, Limit rows, Sample rows, Validate rows |
| **Transform** | 11 | Add column, Split column, Merge columns, Calculate, Duplicate rows, DB Row, Map columns, Parse fields, Normalize, Unpivot, Running total |
| **Combine** | 7 | Append file, Join file, Join rows, Union rows, Group and aggregate, Denormalize, Pivot |
| **Output** | 6 | Log rows, Write file, Write Excel, Write JSON, Write XML, DB Output |

**Engine Guardrails & Limits**

- **Graph & Table Capacity:** up to `60` steps per DAG, `100,000` rows per step, `128` columns, `2,000,000` cells per step, `16 MiB` total text per table, and `256 KiB` (`262,144` bytes) per cell.
- **File Formats & Hardening:** `.csv`, `.tsv`, `.xlsx`, `.json`, `.jsonl`, and `.xml` inputs up to `16 MiB` (`zip-bomb`, XXE, and path-traversal hardened).

</details>

## Repository Layout

| Path | Description |
| --- | --- |
| [`crates/pipecraft-core`](crates/pipecraft-core) | Flat UTF-8 arena engine, 44 components, streaming file I/O, ODBC/DPAPI, schema tracking, Git, and `Map` expression evaluator. |
| [`crates/pipecraft-app`](crates/pipecraft-app) | Native GPU-accelerated `eframe` / `egui` desktop studio (`PipeCraft-Rust.exe`) and offline Private Git exporter. |
| [`crates/pipecraft-agent`](crates/pipecraft-agent) | Cross-platform batch execution agent (`pipecraft-agent`) and confined runner (`pipecraft-runner`) for Windows x64 and Linux x86-64. |
| [`deploy/agent`](deploy/agent) | Unattended service installers (`install-windows.ps1`, `install-linux.sh`), `pipecraft-agent.service`, `postgres-publication.sql`, and `qualify-service.py`. |
| [`deploy/agent/postgres-ha`](deploy/agent/postgres-ha) | Production PostgreSQL 16 HA TLS/WAL configuration templates (`postgresql-ha.conf`, `pg_hba-ha.conf`) and operations runbook. |
| [`deploy/agent/docker`](deploy/agent/docker) | Multi-stage Dockerfile, HAProxy config, health/Prometheus probes (`production_health.py`, `registry_health.py`), and portable packager (`package.py`). |
| [`tools/agent-control`](tools/agent-control) | Control API/scheduler, PostgreSQL & SQLite ledgers, Control Center web UI, standalone private registry, audit/backup/cutover CLIs, and E2E suites. |
| `compose*.yaml` | Topology definitions: [`compose.production.yaml`](compose.production.yaml), [`compose.registry.yaml`](compose.registry.yaml), [`compose.enterprise.yaml`](compose.enterprise.yaml), [`compose.yaml`](compose.yaml), and [`compose.agent.yaml`](compose.agent.yaml). |

## Build, Verification & Qualification

Clone the repository and enter the project directory.

```sh
git clone https://github.com/hstpark/PipeCraft-Rust.git
cd PipeCraft-Rust
```

**Prerequisites:** Rust toolchain (Edition 2021), Python 3.10+ (`python -m pip install -r tools/agent-control/requirements-postgres.txt` for PostgreSQL control-plane tooling), and Docker Engine 25+ / Compose 2.20.2+ (Linux x86-64 containers) for Compose stacks and containerized E2E suites.

### Build & Core Tests

```sh
cargo test -p pipecraft-core
cargo build --release -p pipecraft-app
cargo build --locked --release -p pipecraft-agent --bins
cargo test --locked -p pipecraft-agent -p pipecraft-core
cargo test --locked --workspace
cargo run --release -p pipecraft-core --example bench
```

Optional native confinement probe on a host with Rust and its system linker:

```sh
cargo test --locked -p pipecraft-agent --bin pipecraft-agent host::tests::native_sandbox -- --ignored
```

### Qualification & Fault-Injection Suites

Run these suites in disposable environments:

| Command | Scope Verified |
| --- | --- |
| `python -B tools/agent-control/e2e_production.py` | HAProxy + 2 API replicas with active `/ready` checks, synchronous TLS PostgreSQL 16 replication, registry health/outage recovery, standby promotion, Prometheus metrics, and release revocation. |
| `python -B tools/agent-control/e2e_stress_and_faults.py` | 24 concurrent runs across 4 native workers, mid-burst drain, and 6 storage-loss/corruption drills. |
| `python -B tools/agent-control/e2e_linux_service.py` | `systemd-analyze verify`, `install-linux.sh --check --allow-db` and `--check --upgrade`, `service-check`, interrupted-grant recovery, and clean restarts under `pipecraft-agent`. |
| `python -B tools/agent-control/e2e_postgres_publication.py` | PostgreSQL append, single-key and composite `(text, uuid)` upsert permissions, drift, rollback, replay, and zero-downtime key rotation (`trust-keys`). |
| `python -B tools/agent-control/e2e_native_postgres.py` | Native PostgreSQL Unicode ODBC driver with verified TLS and keyed rollback recovery. |
| `python -B tools/agent-control/e2e_compose.py --enterprise` | Self-managed pilot scheduled export, restart, and revocation (omit `--enterprise` for the SQLite development stack). |
| `python -B -m unittest discover -s tools/agent-control -v` | Full Python unit & integration suite (set `PIPECRAFT_TEST_POSTGRES=1` and `PIPECRAFT_AGENT` to include PostgreSQL and native binary tests). |

For Control Center UI and automated WCAG checks via Playwright, see [`tools/agent-control/tests/browser/README.md`](tools/agent-control/tests/browser/README.md).

### Portable Docker Release Packaging

To rebuild the portable Docker ZIP beside the other agent releases, run:

```sh
python -B deploy/agent/docker/package.py
```

Place `THIRD-PARTY-NOTICES.txt` in the sibling `PipeCraft-Agent-Release` directory, or pass `--output-dir` and `--notices` explicitly.

## Documentation Index

| Category | Guide / Tool | Purpose |
| --- | --- | --- |
| **Architecture & Audit** | [`SYSTEM-MAP-REVIEW.md`](SYSTEM-MAP-REVIEW.md) | End-to-end architecture mapping, verification record, and customer rollout checklist. |
| **Authoring & Export** | [`crates/pipecraft-app/PRIVATE_EXPORT.md`](crates/pipecraft-app/PRIVATE_EXPORT.md) | Offline Private Git export, headless CLI example, and CI/approver handoff. |
| **Control Plane** | [`tools/agent-control/POSTGRES.md`](tools/agent-control/POSTGRES.md) | Production PostgreSQL 16 ledger setup, enrollment, fencing, and backup/restore recovery. |
| **Private Registry** | [`tools/agent-control/PRIVATE_REGISTRY.md`](tools/agent-control/PRIVATE_REGISTRY.md) | Standalone mTLS registry, role matrix, production mode, approval revocation, and integrity scrub. |
| **Development Control** | [`tools/agent-control/README.md`](tools/agent-control/README.md) | Local SQLite control service, load-balancer controls, Control Center, and activity logging. |
| **Native Workers** | [`deploy/agent/README.md`](deploy/agent/README.md) | Linux systemd & Windows SCM installation, trust files, upgrades, containment, and qualification. |
| **Database Pool** | [`deploy/agent/DATABASE.md`](deploy/agent/DATABASE.md) | Opt-in `db-v1` PostgreSQL staging, least-privilege grants, append & keyed upsert rules. |
| **HA & Operations** | [`deploy/agent/postgres-ha/RUNBOOK.md`](deploy/agent/postgres-ha/RUNBOOK.md) | PKI, zero-downtime key/cert rotation, synchronous HA failover, WAL backup, audit, and cutover runbook. |
| **Containers** | [`deploy/agent/docker/README.md`](deploy/agent/docker/README.md) | Production, enterprise pilot, local SQLite, and standalone worker Compose guides. |
| **Console QA** | [`tools/agent-control/tests/browser/README.md`](tools/agent-control/tests/browser/README.md) | Playwright & axe WCAG browser verification suite for Control Center. |
| **Operational CLIs** | [`audit_legacy.py`](tools/agent-control/audit_legacy.py) · [`backup_restore.py`](tools/agent-control/backup_restore.py) · [`reconcile_inventory.py`](tools/agent-control/reconcile_inventory.py) · [`cutover_check.py`](tools/agent-control/cutover_check.py) · [`qualify-service.py`](deploy/agent/qualify-service.py) | Legacy secret auditing, encrypted backup/fenced restore, offline worker inventory reconciliation, cutover gating, and service restart/reboot qualification. |
