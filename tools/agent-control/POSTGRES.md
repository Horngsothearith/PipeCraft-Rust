# PostgreSQL control ledger

Use the PostgreSQL profile for the PipeCraft system map. The run API, scheduler, operator console and CI catalog share a single PostgreSQL database. CI registers release references over mutual TLS. Workers poll the same service, fetch approved packages inside the customer network and resolve their own bindings. The control host needs neither a registry mount nor worker signing keys.

## Try the self-managed pilot

From the Rust workspace root, run the [enterprise Compose deployment](../../compose.enterprise.yaml) with Docker Compose.

```text
docker compose -f compose.enterprise.yaml up -d --build --wait
docker compose -f compose.enterprise.yaml exec console cat /control/operator.token
docker compose -f compose.enterprise.yaml exec control python -B control.py --db "@/control/ledger.dsn" show --run-id first-run
```

Open [Control Center](https://localhost:8543) and sign in with the operator token. Keep the token private. The local certificate comes from a pilot CA. The synthetic orders example should progress to `done`. The example automates approval for a fixed fixture. A deployment handling customer jobs needs independent review of each digest.

The example uses a dedicated internal ledger network and a non-superuser database owner. It uses plaintext PostgreSQL transport inside that network. Configure certificate-verified TLS when using a remote database. The separate [SQLite development profile](README.md) supports direct artifact transfer and test tokens.

## Connect a production PostgreSQL service

Run the following commands from `tools/agent-control` using Python 3.10 or newer. The integration suite exercises PostgreSQL 16.

1. Provision a dedicated database such as `pipecraft`. The service account needs `CONNECT`, permission to create the `pipecraft` schema during bootstrap and ownership of that schema for upgrades. Keep application writers separate from database administrators. Grant no other application access to the schema. Production rejects superusers and roles with database creation, role creation, replication or row security bypass. Review inherited privileges too.
2. Install the pinned driver into the controller and console Python environments with `python -m pip install -r requirements-postgres.txt`.
3. Give each service a private UTF-8 file containing a libpq connection string or PostgreSQL URI. Include a database name. Limit access with mode `0600` on Linux or the equivalent service ACL on Windows. The file can contain up to 16 KiB. For example, use a separate restricted libpq password file.

```text
host=ledger-a.internal,ledger-b.internal port=5432 dbname=pipecraft user=ledger_app sslmode=verify-full sslrootcert=/control/db-ca.pem passfile=/control/pgpass
```

4. Set `PIPECRAFT_PRODUCTION=1` and the same `PIPECRAFT_AUTHORITY_ID` for every API replica, CLI and console. Generate that ID **once per installation** with `python -c "import secrets; print(secrets.token_hex(16))"` and keep the 32 lowercase hexadecimal characters in deployment configuration separate from the database and its backups. The generation identifies the authority and grants no access by itself. Preserve it through ordinary restarts and lossless primary switches. Pass the **file name prefixed with @** to both programs, for example `--db "@/control/ledger.dsn"` or `--db "@C:\ProgramData\PipeCraft\ledger.dsn"`. Keep connection strings and passwords out of process arguments. Production rejects SQLite. Initialize a fresh ledger explicitly and check readiness.

```text
python control.py --db "@/control/ledger.dsn" init-ledger
python control.py --db "@/control/ledger.dsn" ready
```

   Production enforces TCP, TLS 1.2 or later, hostname verification and an explicit trust root. Supply one or more PostgreSQL hosts whose names match the certificates. Each transaction opens a fresh connection, selects a writable server with `target_session_attrs=read-write`, verifies `pg_stat_ssl`, checks durability and validates the configured generation against the ledger. `ready` returns exit code 1 on failure or a dispatch hold. It never creates jobs or claims.

5. Enroll a CI leaf certificate and a separate worker leaf certificate from a trusted CA. The following examples use the default scope `demo/qa/default` and binding `v1`. Set `--tenant`, `--environment` and `--pool` consistently for a different scope.

```text
python control.py --db "@/control/ledger.dsn" allow-ci --runtime csv-v1 --client-cert ci.crt
python control.py --db "@/control/ledger.dsn" allow --agent worker-01 --client-cert worker.crt
python control.py --db "@/control/ledger.dsn" agents
```

Only the pilot supports automatic bootstrap on first enrollment. Serving and polling require an existing authority. Missing secrets, unavailable servers and unknown schema versions fail closed.

6. Create a named administrator using a new randomly generated password of 14 to 128 characters stored in a restricted file. Start the services in separate processes. Bind each to an appropriate private interface, restrict operator access and use separate TLS keys. The example assumes the service can bind TCP 443. A TCP pass-through listener can also forward external 443 to a private unprivileged port while preserving the client certificate handshake. The [production Compose deployment](../../compose.production.yaml) provides two API processes.

```text
python control.py --db "@/control/ledger.dsn" create-user --username site-admin --role admin --password-file /secure/site-admin.password
python control.py --db "@/control/ledger.dsn" serve --host 0.0.0.0 --port 443 --ca clients-ca.pem --cert control.pem --key control.key
python control_center.py serve --db "@/control/ledger.dsn" --host 127.0.0.1 --port 8443 --cert console.pem --key console.key
```

Use the same lease duration and attempt limit in both processes. The console can advance due schedules and expire leases when serving dashboards. The API requires mTLS for workers and CI. The console has separate operator and user authentication. Give named users only the permissions they need. A console role controls operations across the ledger. Separate untrusted administrative domains into distinct deployments.

## Register and schedule a release

Prepare the worker with the endpoint `https://control.internal`, its enrolled client certificate, trusted release and approval public keys and read-only access to the [private registry](PRIVATE_REGISTRY.md). The [pilot provisioning script](../../deploy/agent/docker/enterprise_private.py) shows how the signing, approval and publishing identities exchange only the required files.

In the enterprise example, CI publishes the signed project to the private registry. A separate approver verifies the digest, signs its deployment and returns only the signed `approval.json` to CI. CI checks both signatures and registers the approved reference with `POST /releases` on the control API. The CI state uses `trust/ci.pem` and `trust/ca.pem`. The control endpoint uses TCP 443. The registry endpoint on port 9444 is internal to the customer network.

After signing and approval, replace `DIGEST` with the lowercase SHA-256 digest of the immutable design. The CI host needs `project.flow.json` and `release.json` in `/signed` and the signed approval in `/approved`. Run this command there.

```text
pipecraft-agent register-private --config /ci/agent.json --digest DIGEST --from /signed --approval-dir /approved --release-id orders-v1
```

Then check the catalog and launch the run from the control host.

```text
python control.py --db "@/control/ledger.dsn" releases
python control.py --db "@/control/ledger.dsn" enqueue --run-id orders-001 --digest DIGEST --binding v1
python control.py --db "@/control/ledger.dsn" show --run-id orders-001
python control.py --db "@/control/ledger.dsn" events --limit 20
```

The catalog accepts the tenant, environment, pool, binding revision, release ID, digest, runtime and approval validity window. It rejects additional fields. The PostgreSQL profile disables direct artifact uploads and downloads. Workers verify signatures locally and report failures with fixed error codes. Studio can sync preferences and publishing defaults. Context values and connection profiles stay in the private network. Keep control-visible job names, descriptions and identifiers free of customer data.

A pool has one runtime. Use a separate CI identity, pool and qualified workers for `db-v1`. Enrolling that runtime controls placement. The ledger itself does not publish target rows. Data publication and recovery remain worker responsibilities.

- Repeating the same registration is safe. A newer signed approval can renew a matching digest and binding. A changed digest needs a new release ID.
- Rotate a certificate by repeating `allow-ci` or `allow` for the same identity and scope. Run `revoke-ci` to block new registrations. Use `revoke-release --release-id orders-v1 --binding v1` in the release's scope to block claims and new permits for a registered digest.
- An expired scheduled occurrence remains queued until approval is renewed. An existing commit permit survives cancellation, approval expiry and lost acknowledgements. Resolve uncertain commits against the assigned worker's journal and receipt before considering any replay.

## Primary failover and maintenance

The ledger uses one writer at a time. A database-scoped advisory lock serializes short state transitions across controller and console processes. The application samples PostgreSQL time after taking the lock. Claims, expiry retries, grants and audit events commit before the API returns. Worker execution runs outside the transaction. A unique schedule and due-time pair prevents duplicate occurrences. The original agent and volume remain pinned through retries.

Require `fsync` and `full_page_writes`. The ledger forces `synchronous_commit=on`. To survive host loss without losing acknowledged grants, the database operator must also configure synchronous replication, quorum and fencing. Promote only an eligible, caught-up synchronous replica after the former primary is isolated from all writers. The generation check protects against a misdirected controller. It cannot prevent an isolated primary from accepting writes under its original configuration. Never route simultaneously to independent writable copies. If WAL continuity is uncertain, use the restore procedure below. Retry an uncertain submission with its original request ID. A worker checks its grant before repeating publication.

For planned maintenance, drain workers and wait for active runs to finish. Run `hold-dispatch` through the CLI. The hold persists across restarts, blocks scheduler and console operations, fails readiness and prevents new permits. It cannot retract existing grants. A worker with a confirmed permit can still publish during the outage. `authority-status`, `agents`, `list`, `show`, `events`, `releases` and `schedules` remain available through the local CLI for inspection. With the same authoritative database intact, use `resume-dispatch --reconciled` after checking outstanding grants and all volumes.

## Restore a backup without replaying delivered work

1. Keep encrypted backups and continuous WAL archives outside the cluster. Back up private registry state, journals, receipts, output and any publication databases under separate access controls. Retain matching evidence throughout the replay window. Record the active generation and every worker volume in an independent deployment inventory. Rehearse recovery before cutover.
2. Stop fleet dispatch and isolate both control services and workers, including automation that can restart them. Fence the old primary at the infrastructure level. Restore into an isolated database on a separate endpoint. Keep all API and console replicas disconnected. Use the newest consistent recovery point. Generate a **new** authority ID and give it first to the recovery CLI with the new DSN. Keep the previous ID for the next command.

```text
python control.py --db "@/control/ledger.dsn" fence-restore --previous-authority OLD_ID
python control.py --db "@/control/ledger.dsn" authority-status
```

3. The command atomically rotates the generation, invalidates stored Studio user tokens and holds dispatch. Compare the listed volumes with the independent inventory. Include revoked and offline workers. Missing volumes, post-backup registrations or missing publication records require investigation before proceeding. Review login, certificate, release and schedule changes made after the backup. Rotate credentials as needed while the services remain isolated.
4. On each stopped worker run the [private inventory verifier](reconcile_inventory.py) as the service identity. Give the command a new output file outside worker state. It requires exclusive access to the agent lock, checks identity, pending seals, receipts and delivered CSV bytes, and exports only the generation, volume, agent and fixed run metadata. Transfer the resulting reports through a trusted administrative channel. These reports are operator-provided evidence and do not authenticate their origin.

```text
python reconcile_inventory.py --root /var/lib/pipecraft-agent --authority-id NEW_ID --output /secure/worker-01.json
```

5. For a database worker also supply `--database-records /secure/destination.json`. A DBA must produce this JSON array privately from the destination. The query below covers one worker owning the destination. For shared destinations, reconcile the complete set, then partition by the assigned worker using the independent inventory. Investigate unassigned records. Keep this file off the control host.

```sql
SELECT COALESCE(json_agg(r), '[]'::json)
FROM (
    SELECT run_id, output_id, binding, release_sha256, output_sha256, row_count,
           installation_id, snapshot_sha256, source_rows
    FROM pipecraft.receipts FULL JOIN pipecraft.progress USING (run_id, output_id)
    CROSS JOIN pipecraft.installation
) AS r;
```

6. Confirm that each grant is consistent with the corresponding journal and destination, including the case where a backup predates a permit. Reconcile the registry, approval history and private bindings. Supply one report per pinned volume.

```text
python control.py --db "@/control/ledger.dsn" resume-dispatch --reconciled --inventory worker-01.json --inventory worker-02.json
python control.py --db "@/control/ledger.dsn" ready
```

7. Missing evidence for a grant or completion, evidence for a run absent from the backup, inconsistent identities and stale reports block reopening. Recover a later WAL position or investigate the discrepancy with the data owner. Never remove evidence or issue a new run ID to force replay. After a successful check deploy the new ID to all services, ensure the old authority stays isolated, and restart the workers against the original control hostname. Review committing runs through acknowledgement.

PostgreSQL schema version 5 upgrades versions 1–4 transactionally, preserving identities, grants and history. Back up first and stop older controller and console processes. Older databases lack a production generation. To adopt an existing pilot, first qualify its credentials, certificates, storage and private worker records. Then follow the isolated restore procedure with `--previous-authority unbound`. SQLite has separate history and no automatic import. Never run identical schedules against two ledgers.

Use [backup_restore.py](backup_restore.py) (`backup`, `verify`, `reconcile`) with the HA/TLS/WAL templates and operator runbook in [deploy/agent/postgres-ha/RUNBOOK.md](../../deploy/agent/postgres-ha/RUNBOOK.md). Before migrating off a legacy installation, run [audit_legacy.py](audit_legacy.py) to flag stored secrets/tokens/active schedules, rotate any exposed credentials, and gate cutover with [cutover_check.py](cutover_check.py) (including `--compare-csv` shadow comparisons). Set `PIPECRAFT_AUDIT_STDOUT=1` or `PIPECRAFT_AUDIT_LOG` for opt-in structured JSON SIEM audit events, pass `--health-port 9445` to `control.py serve` for active HAProxy HTTP `/ready` checks, and call `production_health.py api|console --prometheus` for Prometheus scrape output.

## Verification

Install the driver, start Docker and run the disposable suite from this directory. It creates a fresh PostgreSQL 16 container with a random loopback port and a non-superuser account. The test database is in memory and the suite cleans up its container on exit. It does not read a deployment DSN.

```powershell
$env:PIPECRAFT_TEST_POSTGRES = "1"
python -B -m unittest -v test_postgres_ledger test_reconcile_inventory test_audit_legacy test_cutover_check test_backup_restore
```

On Linux use `PIPECRAFT_TEST_POSTGRES=1 python3 -B -m unittest -v test_postgres_ledger test_reconcile_inventory`. Install OpenSSL for the disposable test certificates. The suite covers concurrent claims, permit and cancellation races, retry placement, catalog validation, upgrade rollback, user roles, telemetry, logging and console API requests. The recovery drill takes real PostgreSQL dumps before and after a grant and restores each to a new database. It uses synthetic worker reports and checks that a backup missing a known grant cannot reopen.
