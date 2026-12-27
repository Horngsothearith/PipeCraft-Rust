# PipeCraft Studio (Rust)

Native Rust port of **PipeCraft Studio** — single standalone 64-bit Windows executable (`PipeCraft-Rust.exe`), zero .NET runtime, zero WebView2, flat UTF-8 arena tables, multi-core `rayon` expression evaluation, and full feature parity with PipeCraft Studio.

## Run the agent with Docker Compose

From the folder containing `compose.yaml`, run `docker compose up -d --build --wait`. This starts a Linux x86-64 worker, a private scheduler and a [local Control Center](https://localhost:8443). Get the sign-in token with `docker compose exec console cat /control/operator.token`. The console uses a local certificate.

See the [Docker guide](deploy/agent/docker/README.md) for the signed sample export, persistent data and the standalone worker that connects to an existing controller.

## Workspace layout

- `crates/pipecraft-core`: Core data engine library
  - Flat UTF-8 arena `Table` (`Vec<u8>` + `Vec<u32>` offsets — zero per-cell heap allocations) with propagated SQL column declarations (`DbColumnSpec`)
  - Streaming CSV/TSV, JSON, JSONL, XML (`quick-xml`), and Excel `.xlsx` (`zip` + `quick-xml`, zip-bomb/XXE/path-traversal hardened)
  - All **44** local Sources / Prepare / Transform / Combine / Output components (including **DB Connection**, **DB Input**, **DB Output**, and **DB Row**)
  - Database connectivity via native Windows ODBC (`odbc32.dll`) for SQL Server, PostgreSQL, MySQL, and generic ODBC/DSN with Windows DPAPI (`crypt32.dll`) password encryption binary-compatible with PipeCraft Studio (`Workspace\Connections\*.db.json`)
  - Database source schema tracking, live target comparison, local schema history (`Workspace\Connections\Schema\*.json`), `Show error` vs `Override` policies, and transactional `VARCHAR`/`NVARCHAR` widening with collation preservation
  - Reusable workspace contexts (`Workspace\Contexts\*.ctx.txt`) and workspace Git integration (`init`, branch switching/creation, status, history, `commit`, `pull`, `push`, automatic `.gitignore`)
  - Compiled `Map` expression evaluator with Unicode grapheme clusters (`unicode-segmentation`), exact `Decimal` math (`rust_decimal`), and `rayon` parallel execution
  - Full compatibility with `Workspace\Projects\*.flow.json` (v1 & v2 graphs), `Workspace\Input`, `Workspace\Output`, `Workspace\saved.txt`, `Workspace\saved-references.txt`, and `Workspace\.session` locking
  - Embedded `Reference.tsv` indexing **571** component names across 19 families
- `crates/pipecraft-app`: Native GPU-accelerated `eframe` / `egui` desktop studio
  - Midnight Indigo & Electric Blue **PipeCraft Studio** theme and brand header
  - Editable **Transformation flow** builder (`Source → Transform → Target`) with 8 curated sample transformations, in-place **Change source / Change transformation / Change target**, and inline **Insert transformation** on links and incoming ports
  - Interactive node-graph canvas with stage badges (`01 SOURCE`, `02 TRANSFORM`, `03 TARGET`), zoom/pan, fit-to-canvas, auto-arrange, draggable ports (Main, Reject, Lookup), clickable link pills, context menus, and row-count badges
  - Palette (search, star favorites, click/place) + Repository sidebar (Git status card, Job designs, Input files, reusable Contexts, DB connections)
  - Live Inspector (Workspace Home + step settings + `Compare schema` + Incoming rows wiring), virtualized Data / Rejects / Schema (color-coded drift actions) / Run log dock
  - Modals: **Database Connections Manager** (`Ctrl+Shift+D`), **Workspace Git Repository** (`Ctrl+Shift+G`), **Component Finder** (`Ctrl+Alt+K`), **Job Context & Reusable Contexts** (`Ctrl+Shift+P`), **Map Columns Expression Editor**, **Open/Save Project**, and **Workspace Folders**
- `crates/pipecraft-agent`: Native cross-platform batch execution agent (`pipecraft-agent` + `pipecraft-runner`) for Windows x64 and Linux x86-64
  - Two-signature release/approval verification (`ring` Ed25519), immutable input snapshots, crash-safe journaled publication (`rename_noreplace`), and outbound mTLS (or explicit loopback dev HTTP) polling
  - Per-attempt OS confinement: Windows capability-free AppContainer + Job Object + ancestor pinning; Linux unprivileged Landlock + x86-64 seccomp BPF + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_*` + `close_range`
  - Built-in Windows Service Control Manager (`service`) and Linux systemd (`serve`) host integration, plus offline `demo`, `pack`, `approve`, `install-release`, `stage-input`, and `run` CLI commands
- `deploy/agent`: Unattended service installers and deployment guide (`install-windows.ps1`, `install-linux.sh`, `pipecraft-agent.service`, `README.md`)
- `tools/agent-control`: Reference single-node SQLite control plane (`control.py`) with pool **job load balancing** (`least_loaded`, `round_robin`, `weighted`, `fifo`, worker weights, graceful draining, failover grace), **PipeCraft Control Center** web console (`control_center.py` + `ui/`), mTLS leaf pinning, binding-aware scheduling, cross-platform tests and Docker Compose integration tests

## Build & test

```cmd
cargo test -p pipecraft-core
cargo build --release -p pipecraft-app
cargo build --locked --release -p pipecraft-agent --bins
cargo test --locked -p pipecraft-agent -p pipecraft-core
cargo run --release -p pipecraft-core --example bench
```

To test Docker deployment in a temporary Compose project, run `python -B tools/agent-control/e2e_compose.py`. To rebuild the portable Docker ZIP beside the other agent releases, run `python -B deploy/agent/docker/package.py` with the release notices present in the sibling `PipeCraft-Agent-Release` directory.
