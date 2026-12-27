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

## Connect an existing PostgreSQL service

Run the following commands from `tools/agent-control` using Python 3.10 or newer. The integration suite exercises PostgreSQL 16.

1. Provision a dedicated database such as `pipecraft`. The service account needs `CONNECT`, permission to create the `pipecraft` schema during bootstrap and ownership of that schema for upgrades. Keep application writers separate from database administrators. Grant no other application access to the schema.
2. Install the pinned driver into the controller and console Python environments with `python -m pip install -r requirements-postgres.txt`.
3. Give each service a private UTF-8 file containing a libpq connection string or PostgreSQL URI. Include a database name. Limit access with mode `0600` on Linux or the equivalent service ACL on Windows. The file can contain up to 16 KiB. For example, use a separate restricted libpq password file.

```text
host=ledger.internal port=5432 dbname=pipecraft user=ledger_app sslmode=verify-full sslrootcert=/control/db-ca.pem passfile=/control/pgpass
```

4. Pass the **file name prefixed with @** to both programs, for example `--db "@/control/ledger.dsn"` or `--db "@C:\ProgramData\PipeCraft\ledger.dsn"`. Keep connection strings and passwords out of process arguments. Each transaction opens a fresh connection and reads the file again. A plain file name selects SQLite.
5. Enroll a CI leaf certificate and a separate worker leaf certificate from a trusted CA. The following examples use the default scope `demo/qa/default` and binding `v1`. Set `--tenant`, `--environment` and `--pool` consistently for a different scope.

```text
python control.py --db "@/control/ledger.dsn" allow-ci --runtime csv-v1 --client-cert ci.crt
python control.py --db "@/control/ledger.dsn" allow --agent worker-01 --client-cert worker.crt
python control.py --db "@/control/ledger.dsn" agents
```

The first enrollment or an explicit console `--init-db` initializes the schema in the existing database. Serving and polling require an existing authority. Missing secrets, unavailable servers and unknown schema versions fail closed.

6. Start the services in separate processes. Bind each to an appropriate private interface, restrict operator access and use separate TLS keys. The example assumes the service can bind TCP 443. A TCP pass-through listener can also forward external 443 to a private unprivileged port while preserving the client certificate handshake. Restrict the operator token file to the console service.

```text
python control.py --db "@/control/ledger.dsn" serve --host 0.0.0.0 --port 443 --ca clients-ca.pem --cert control.pem --key control.key
python control_center.py serve --db "@/control/ledger.dsn" --host 127.0.0.1 --port 8443 --cert console.pem --key console.key --admin-token-file operator.token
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

## Storage and recovery

The pilot uses one writer at a time. A database-scoped advisory lock serializes short state transitions across controller and console processes. The application samples PostgreSQL time after taking the lock. Claims, expiry retries, grants and audit events commit before the API returns. Worker execution runs outside the transaction. A unique schedule and due-time pair prevents duplicate occurrences. The original agent and volume remain pinned through retries.

Keep PostgreSQL durability enabled, back up the database and synchronize its clock. Protect backups and activity logs as sensitive operational data. On restore, stop dispatch, fence the previous authority and reconcile outstanding grants with every worker's journal and receipts before re-enabling scheduling.

PostgreSQL schema version 4 upgrades versions 1–3 in one transaction on first access, preserving existing identities, grants and history. Back up first and stop older controller and console processes before upgrading. The PostgreSQL and SQLite version numbers are independent. There is no automatic import of SQLite history. Avoid running identical schedules against two ledgers.

## Verification

Install the driver, start Docker and run the disposable suite from this directory. It creates a fresh PostgreSQL 16 container with a random loopback port and a non-superuser account. The test database is in memory and the suite cleans up its container on exit. It does not read a deployment DSN.

```powershell
$env:PIPECRAFT_TEST_POSTGRES = "1"
python -B -m unittest -v test_postgres_ledger
```

On Linux use `PIPECRAFT_TEST_POSTGRES=1 python3 -B -m unittest -v test_postgres_ledger`. The suite covers concurrent claims, permit and cancellation races, retry placement, catalog validation, upgrade rollback, user roles, telemetry, logging and console API requests.
