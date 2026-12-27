# PipeCraft agent with Docker Compose

Use Docker Desktop in Linux container mode or a Linux x86-64 host with Docker Engine 25+ and Compose 2.20.2+ with BuildKit. The runner needs Landlock, seccomp and `close_range` on the Docker host kernel. ARM emulation is unsupported. No host Rust, Python, OpenSSL or systemd installation is needed.

Run the commands from the folder containing `compose.yaml`. For the Docker ZIP, extract the entire folder first. The ZIP includes the matched Linux binaries. The source checkout compiles them with Cargo inside Docker.

## Run the production control plane (`compose.production.yaml`)

`compose.production.yaml` deploys the control plane only. Customer registries, signing keys and worker identities stay off this host.

- **`control-a` and `control-b`** run two stateless `production-control` API replicas (`control.py` on port `9443`, internal HTTP readiness probe `GET /ready` on port `9445`) connected to your external PostgreSQL ledger via verified TLS (`sslmode=verify-full`).
- **`control`** runs HAProxy TCP pass-through on port `443` forwarding mTLS unchanged to API replicas that pass active HTTP `GET /ready` checks on port `9445`, with a local-only readiness probe at `http://127.0.0.1:8404/ready`.
- **`console`** runs Control Center with `PIPECRAFT_PRODUCTION=1` (named individual accounts only, HSTS, login rate limiting, 30-minute idle timeout, authority status `GET /api/authority`, release revocation `POST /api/releases/revoke`, and externally managed audit policy) on `127.0.0.1:${PIPECRAFT_PRODUCTION_CONSOLE_PORT:-8643}`.

Set these variables before starting:

- `PIPECRAFT_AUTHORITY_ID` — 32 lowercase hex characters generated once per installation (`python -c "import secrets; print(secrets.token_hex(16))"`). Keep it separate from database backups.
- `PIPECRAFT_CONTROL_DIR` — private read-only directory containing `ledger.dsn`, `ca.pem`, `server.pem` and `server.key` for the API replicas.
- `PIPECRAFT_CONSOLE_DIR` — private read-only directory containing `ledger.dsn`, `server.pem` and `server.key` for the console (plus `db-ca.pem` or the referenced `sslrootcert`).
- Optional SIEM JSON audit output: set `PIPECRAFT_AUDIT_STDOUT=1` or `PIPECRAFT_AUDIT_LOG=/path/to/audit.jsonl` (operational identifiers only, no secrets or customer rows).

Each API and console container runs `production_health.py` locally (`--prometheus` emits Prometheus gauges) to report readiness, dispatch hold/restore flags, TLS expiry within 30 days, queue age, overdue leases, active commits and expiring approvals without calling `tick` or issuing permits. Run the standalone registry separately with `compose.registry.yaml`, which sets `PIPECRAFT_PRODUCTION=1` and runs `registry_health.py` to verify TLS expiry, blob/DB integrity, and production invariants.

Verify the full topology against a disposable synchronous TLS PostgreSQL 16 primary/standby pair with:

```sh
python -B tools/agent-control/e2e_production.py
```

## Run the enterprise system map

```sh
docker compose -f compose.enterprise.yaml up -d --build --wait
docker compose -f compose.enterprise.yaml exec console cat /control/operator.token
docker compose -f compose.enterprise.yaml exec agent cat /state/output/first-run/paid-orders.csv
```

Open [Control Center](https://localhost:8543) with the local operator token. Allow the worker to finish `first-run` before reading the CSV. Check the local certificate fingerprint with `docker compose -f compose.enterprise.yaml exec console openssl x509 -in /control/server.pem -noout -fingerprint -sha256`. The console is the only host port. Set `PIPECRAFT_ENTERPRISE_PORT` to change it.

The offline bootstrap creates local test identities. Private CI publishes a signed design to an internal registry. A separate approver automatically accepts only the pinned orders example. CI registers the approved reference over mTLS on port 443. The Linux worker polls, fetches by digest, verifies both signatures and publishes on its own volume after a permit. The PostgreSQL 16 ledger has a dedicated internal network. The demo uses plaintext PostgreSQL transport on this network. Use verified TLS for remote databases.

Run `docker compose -f compose.enterprise.yaml down` to stop while keeping all volumes. Keep each project's volumes together. The enterprise and development projects have separate data, keys, ledgers and schedules. Enabling the same real job in both can duplicate delivery. This single-host demonstration uses a local CA and generated sample keys. For deployment, provision independent identities, approval review and your own trust roots. See `tools/agent-control/POSTGRES.md` and `tools/agent-control/PRIVATE_REGISTRY.md`.

## Run the SQLite development stack

```sh
docker compose up -d --build --wait
docker compose logs agent
docker compose exec console cat /control/operator.token
```

Open [https://localhost:8443](https://localhost:8443) and paste the operator token. The certificate is issued by a local CA, so browsers can show a trust warning. To check the SHA-256 fingerprint against the browser, run `docker compose exec console openssl x509 -in /control/server.pem -noout -fingerprint -sha256`. Only the console is published, on IPv4 loopback. To change its port, put `PIPECRAFT_CONSOLE_PORT=18443` in `.env` before starting.

On first start, `setup` enrolls `docker-01`, creates private credentials and queues a signed **Order routing** job. It then exits with code 0. The worker polls `control` over mutual TLS and runs each job inside the Linux sandbox. Look for `first-run` in **Runs** with 9 accepted rows and 3 rejected rows in the agent log. To run the job again, select **Order routing** in **Jobs** and use a new run ID.

```sh
docker compose ps
docker compose exec control python -B control.py --db /control/control.db agents
docker compose exec agent cat /state/output/first-run/paid-orders.csv
docker compose cp agent:/state/output/first-run/paid-orders.csv ./paid-orders.csv
```

`docker compose down` stops the stack and keeps both named volumes. Start again with the same command and project name. The worker ID, receipts, output files, controller ledger and login token persist. Keep the two volumes together. **Adding `-v` to `down` permanently deletes them.** A normal restart preserves enrollment and queues no additional sample run.

This stack is for local evaluation. The sample approval and TLS certificates last 365 days. Setup discards its temporary CA and signing private keys. Use the standalone configuration below with your own controller and signing process for managed jobs.

## Run only the worker against an existing controller

1. Copy `worker.env.example` to `.env`. Set a unique `PIPECRAFT_AGENT_ID`, the control HTTPS origin on port 443, tenant, environment, pool and binding. Set `PIPECRAFT_PRIVATE_REGISTRY_URL` to a separate, reachable HTTPS origin in your network. Inside a container, `localhost` is the container itself.
2. Enroll the worker ID, scope and public client certificate with both services. The controller pins the new volume ID on first registration. Use a separate ID, certificate and Compose project (`-p`) for each worker.
3. Set `PIPECRAFT_PROVISION_DIR` to a dedicated private folder readable by container UID 10001. The default is `./provision`. Supply only the following worker files. Keep the CA private key and both signing private keys off the worker.

```text
provision/
  trust/
    ca.pem             trusted CA bundle for control and registry
    client.pem         worker certificate chain followed by its private key, PEM
    release.pub        raw 32-byte Ed25519 release public key
    approval.pub       distinct raw 32-byte Ed25519 approval public key
  connections/         database pool only
    reader.db.json
    publisher.db.json
  releases/            optional for local development
    <digest>/          lowercase SHA-256 returned by pack
      project.flow.json
      release.json
      approval.json
  input/               optional
    orders.csv
```

```sh
docker compose -f compose.agent.yaml up -d --build --wait
docker compose -f compose.agent.yaml logs --tail 30 agent
docker compose -f compose.agent.yaml exec agent cat /state/volume.id
```

This project has its own volume and publishes no ports. At each start, it reads trust files from the read-only provision folder and stages closed `*.csv` files before polling. A private worker fetches the approved release on every new attempt. For a dedicated `db-v1` pool set `PIPECRAFT_ALLOW_DB=true`, supply the local profiles and provide their password variables and PostgreSQL CA privately to the service. See `deploy/agent/DATABASE.md`. Leave the option disabled on CSV workers.

Only for the SQLite demo, clear `PIPECRAFT_PRIVATE_REGISTRY_URL` to use locally imported releases or development artifact downloads. A development controller can use a different port such as 9443.

Stop the worker with `docker compose -f compose.agent.yaml down` before replacing these files, then start it again. Remove expired bundles from the provision folder before startup. Removing a provision file leaves its previously imported copy in state. Use the agent's revocation settings to block installed digests.

## Checks and troubleshooting

- The worker health check confirms the supervisor is running after sandbox preflight. Verify **Online** in Control Center or a recent `last_seen` on the controller before dispatching jobs. A retry in the logs can indicate a certificate, endpoint or enrollment mismatch.
- If preflight fails, verify kernel support for the sandbox on the Docker host. The worker needs no added capabilities, privileged mode or special seccomp profile.
- Keep the entire state on its named Linux volume. Windows bind mounts are suitable for the read-only provision folder. Never run two supervisors against one volume or change the assignment of an unreconciled worker.
- Retrieve a standalone result with `docker compose -f compose.agent.yaml cp agent:/state/output/RUN_ID/FILE.csv ./FILE.csv`. Its publication receipt lives at `/state/journal/RUN_ID.receipt.json`.
