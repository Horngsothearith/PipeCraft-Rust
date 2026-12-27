# PipeCraft pilot control service

For the system map's control plane, follow the [PostgreSQL ledger guide](POSTGRES.md). It covers certificate enrollment, a reference-only catalog and the separate worker and operator APIs.

The examples below use the **local SQLite development mode**. Use Python 3.10+ with SQLite 3.24+ and TLS support. No packages are required. Run the commands from this directory. On Linux, use `python3` if that is the installed name. Run one scheduler on a private network. Windows and Linux x64 agents poll it over HTTPS.

## Connect agents

1. Choose a private local directory for the database and credentials. Restrict it to the operator and service account with Windows ACLs or Linux mode `0700`. The examples assume the paths shown resolve there. Keep keys and data outside source control.
2. Obtain a server certificate and one unique client certificate per agent from your private CA. The server certificate must cover the hostname or IP used by the agents. Use PEM, TLS server or client purposes as appropriate, and include intermediate certificates in the corresponding chains. Keep each client private key on its worker. The control service needs only the worker's public leaf certificate for enrollment.
3. Initialize each worker for the HTTPS endpoint. Put the server CA PEM in its `trust/ca.pem` and the worker's client chain and private key in `trust/client.pem`. Restrict read access to the service account.
4. Run these commands on the control host. Use its private interface address for remote workers. The default address `127.0.0.1` allows same-host connections only.

```text
python control.py --db control.db allow --agent node1 --client-cert node1.crt
python control.py --db control.db allow --agent node2 --client-cert node2.crt
python control.py --db control.db serve --cert server.crt --key server.key --ca ca.crt --host 127.0.0.1 --port 9443
```

`allow` creates the database if missing. All other commands require it to exist. The server authenticates the certificate chain and matches the leaf SHA-256 fingerprint to the agent ID on every request. The first registration pins the OS and the random volume ID from the worker's `volume.id`. For explicit provisioning, use `allow --volume <32-lowercase-hex>` with that ID. Use unique agent IDs and volumes, including after cloning a VM.

To rotate a certificate, run `allow` again with the same scope and new certificate. Restart the worker with its new identity to register again. `revoke --agent node1` immediately blocks new API requests, including renewals. A new `allow` re-enables that identity. A previously granted publication permit remains valid.

### Same-host development only

Use an isolated test database and a throwaway token. Create a random token in a new private file, then securely copy it into the worker's `trust/token`. Initialize the worker with `--dev-loopback --endpoint http://127.0.0.1:8080`. Never forward this port.

```text
python -c "import secrets, pathlib; p=pathlib.Path('token.txt'); p.open('xb').write(secrets.token_hex(32).encode()); p.chmod(0o600)"
python control.py --db test.db allow --agent node1 --token-file token.txt
python control.py --db test.db serve --dev-loopback --port 8080
```

Development mode requires a literal `127.0.0.1` listener. It accepts a bearer token of 16–256 visible ASCII characters. The CLI strips one trailing line break and stores only a fingerprint. HTTPS mode rejects bearer tokens.

## Queue, schedule and inspect runs

Use a second shell. Replace `DIGEST` with the lowercase 64-character digest returned by the agent's `pack` command. Install and approve that release on all eligible workers before queuing it. In development, substitute `test.db` for `control.db`.

```text
python control.py --db control.db enqueue --run-id orders1 --digest DIGEST --binding v1 --os any
python control.py --db control.db schedule --schedule-id hourly --digest DIGEST --every-seconds 3600
python control.py --db control.db agents
python control.py --db control.db schedules
python control.py --db control.db list --limit 20
python control.py --db control.db show --run-id orders1
python control.py --db control.db events --limit 20
python control.py --db control.db pause --schedule-id hourly
python control.py --db control.db cancel --run-id orders1
python control.py --db control.db resume --schedule-id hourly
```

- `allow`, `enqueue` and `schedule` share defaults `--tenant demo --environment qa --pool default`. Use matching values on the agent. The scheduler checks this scope, the `csv-v1` runtime, `--os any|windows|linux` and the binding revision. Workers verify the deployment signature, release and binding locally. Use separate pools for different release availability.
- Each worker advertises its configured binding at registration. A job requiring `--binding v2` stays queued while only `v1` workers are available. Inspect `agents` to see the registered revisions. Before changing a worker's binding, finish or reconcile its assigned runs, including expired attempts queued for retry. Then restart it with the new binding and matching approval.
- IDs are global within a database, 1–64 lowercase ASCII letters, digits, hyphens or underscores. Start with a letter or digit and avoid Windows device names. The `sched_` run prefix is reserved. Repeating a request with identical parameters preserves its original due time. A conflicting reuse fails.
- `--due` is a whole UTC Unix second. Omit it to start immediately. An enabled schedule creates one durable run per due time. The scheduler catches up missed occurrences in order, including after pause or downtime. Each tick processes up to 128 schedules with one occurrence each. Pausing prevents new occurrences from being created. Cancel individual queued or running occurrences separately.
- `serve --lease-seconds 60 --max-attempts 3` shows the defaults. Each agent holds one active run. Before a permit, expiry retries the same run only on the original agent and volume, then records `lease_expired` at the attempt limit. Explicit worker failures are terminal.
- A successful permit moves a run to `committing`. Cancellation after this point returns the existing state. A permit never expires. If an acknowledgement is lost, restart the same worker with the same disk to reconcile it. Inspect stuck commits and preserve the journal and output. Do not queue a replacement or move the run to another host.

## Scope and recovery

This is a single-node SQLite pilot using Python's standard HTTP server. Keep it behind network controls. It provides no high availability, remote administration, automated PKI, centralized package storage or host attestation. Protect the state directory from modification and track event retention and available disk space. An operator with database write access controls every scope. Synchronize the server clock.

Stop the authority and CLI writers before copying its state. After a restore, disable dispatch and fence the old service. Reconcile every worker journal and receipt with the ledger, including grants absent from the backup, before enabling dispatch. A restored database alone cannot authorize republication.

## Job load balancer

Each `(tenant, environment, pool)` supports pool-level load balancing across online, non-draining workers (`least_loaded` default, `round_robin`, `weighted`, or `fifo`) with automatic failover after `--grace-seconds` and graceful worker draining:

```text
python control.py --db control.db pool-policy --tenant acme --environment prod --pool batch --strategy weighted --grace-seconds 5 --online-window 30
python control.py --db control.db pools
python control.py --db control.db weight --agent node1 --weight 3
python control.py --db control.db drain --agent node2
python control.py --db control.db undrain --agent node2
```

- Pinned retries (`owner IS NOT NULL`) always stay on their original worker and volume, even while draining, preserving crash-recovery and no-overwrite CSV safety.
- All load-balancer settings (pool strategy, grace/heartbeat windows, worker weights, live load bars, and drain/undrain toggles) are also configurable in the Control Center web UI.

## Control Center web console

`control_center.py` runs an optional operator web UI on a separate port from `control.py serve`, sharing the same SQLite ledger without exposing admin routes to agents.

Quick self-contained demo on loopback (creates a disposable database with sample Windows/Linux agents, schedules, and runs):

```text
python control_center.py demo --port 8090
```

Attach to an existing control database:

```text
# Loopback only (prints a one-time operator token if --admin-token-file is omitted)
python control_center.py serve --db control.db --port 8090

# Remote operator access requires HTTPS (--cert and --key) and --admin-token-file
python control_center.py serve --db control.db --host 0.0.0.0 --port 8443 --cert console.crt --key console.key --admin-token-file operator.token
```

Pass `--allow-dev-tokens` only when enrolling loopback development workers from the UI. Production deployments enroll workers using their public PEM leaf certificate only.

### Database logging (Log everything to DB)

By default, Control Center stores comprehensive activity logs (authentication events, access denials, API requests, agent traffic, job/run/schedule/admin operations, and errors) in the built-in local **SQLite (DB Lite)** database (`activity_logs` table in `control.db`).

Administrators (role permission `logging:manage`) can open **Database logging** in Control Center to:
- Toggle **Log everything to database** or select individual event categories and retention days.
- Switch log storage from local SQLite (DB Lite) to a custom SQLite file, **PostgreSQL** (`psycopg` / `psycopg2`), **MySQL / MariaDB** (`pymysql` / `mysql-connector-python`), or **SQL Server** (`pyodbc`).
- Test the target connection before saving, auto-create the log table and indexes, enable automatic fallback to local SQLite if the external DB is unreachable, migrate existing local logs and historical `events`, and purge expired entries.
- Browse, filter, inspect, and export entries under **Audit events → Full activity log** (passwords, tokens, cookies, CSRF tokens, and DSNs are always redacted).

When running `control` and `console` in Docker, set `PIPECRAFT_LOCALHOST_HOST=host.docker.internal` (configured in `compose.yaml`) so `localhost` / `127.0.0.1` connects to a database server running on the Docker host.

### Release update notifications

Control Center checks for newer stable PipeCraft releases in the background (`hstpark/PipeCraft-Rust` on GitHub Releases by default) without blocking requests or relaxing browser CSP (`connect-src 'self'`). When a newer version is detected, it exposes `updates` on `GET /api/overview`, full release details and assets on `GET /api/updates` (and manual refresh via `POST /api/updates/check`), and shows a topbar pill, dismissible notification banner, sidebar version button, and Software Updates modal.

Environment variables:

- `PIPECRAFT_UPDATE_CHECK=0` (`0`, `false`, `off`, `no`) — disable update checks for air-gapped deployments.
- `PIPECRAFT_UPDATE_URL=<url>` — override the release feed URL (`https://` or loopback `http://`).
- `PIPECRAFT_UPDATE_REPO=<owner/repo>` — override the GitHub repository checked via `/releases/latest`.
- `PIPECRAFT_UPDATE_INTERVAL_SECONDS=<300..86400>` — cache TTL between background checks (default `21600` / 6 hours).
- `PIPECRAFT_UPDATE_CA_FILE=<path>` — custom CA certificate bundle for internal HTTPS update mirrors.

## Tests

```text
python -B -m unittest -v test_control
```

The tests use temporary directories and loopback sockets. The TLS tests use the OpenSSL CLI from PATH or Git for Windows to create temporary certificates and skip when it is missing. For the full suite, build both native binaries, set `PIPECRAFT_AGENT` to the absolute path of the agent executable with its sibling runner, then run `python -B -m unittest -v`.

The native suite checks byte-for-byte CSV output, accepted and rejected row counts, mutual TLS, development HTTP, missing approvals, changed projects and cancellation. It drops requests and replies around publication, checks that a conflicting file blocks further claims, and verifies an expired run reuses its original Unicode input after the landing file changes.

