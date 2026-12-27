# PostgreSQL database pool

Use this opt-in path for bounded PostgreSQL jobs in the customer network. A signed design can append new rows or insert and update rows by 1–8 unique key columns. The scheduling ledger and the publication database serve different purposes. **Run the publication SQL only on the destination.** The scheduler never needs credentials for either the source or the destination.

## Prepare the destination

1. Create a dedicated read-only login for the source and a different publisher login for the destination. Give each login access only to the required database, schemas and objects. The agent rejects PostgreSQL superusers, roles with administrative attributes and membership in server-file or server-program roles. Review inherited privileges and functions accessible to the reader.
2. Have the destination owner create the final, ordinary logged table without identity or generated columns. Match the complete approved output including column names, case and types. Use a destination database dedicated to the deployment scope. Require a writable primary with `fsync` enabled. The agent rejects active user triggers, row security, rewrite rules and table inheritance on the target and publication evidence. The worker does not create or alter tables.
3. As the destination owner, run [postgres-publication.sql](postgres-publication.sql) once. The script creates one installation ID, an append-only receipt table and a progress table with mutually required keys. It fails on an existing `pipecraft` schema. Preserve that schema across upgrades. The worker verifies the primary keys and both foreign keys before a permit and again during recovery.
4. Adapt these example grants to your logins and tables. Run the first grant on the source and the other grants on the destination. Grant schema usage separately if required by your database policy.

```sql
GRANT SELECT ON public.orders TO pc_reader;

GRANT SELECT, INSERT ON public.paid_orders TO pc_writer;
GRANT USAGE ON SCHEMA pipecraft TO pc_writer;
GRANT SELECT ON pipecraft.installation TO pc_writer;
GRANT SELECT, INSERT ON pipecraft.receipts, pipecraft.progress TO pc_writer;
```

The publisher reads metadata and verifies receipts. Keep table ownership, database and schema creation, deletion, truncation, trigger creation and role administration with the DBA. Do not allow the publisher to modify the installation ID or update the evidence tables. Keep the target and evidence in the same database. Check privileges inherited from `PUBLIC` and other roles. In particular, older PostgreSQL installations may grant schema creation to everyone on `public`. Use a private target schema or have the DBA restrict its grants.

### Optional keyed updates

For example, the DBA can provision a paid order destination and allow the publisher to update only the two non-key columns.

```sql
CREATE TABLE public.paid_orders (
    order_id bigint PRIMARY KEY,
    status text,
    amount numeric(12,2)
);
GRANT SELECT, INSERT, UPDATE (status, amount) ON public.paid_orders TO pc_writer;
```

Use **Upsert by key** with **Unique key column(s)** set to `order_id` (or a comma-separated list of 1–8 distinct exact column names for a composite constraint, e.g., `tenant_id, order_id`). Match column names exactly. Every key column must be non-null and part of one exact validated immediate primary key or unique constraint with types in `smallint` (`int2`), `integer` (`int4`), `bigint` (`int8`), `uuid`, `text`, `varchar` (`varchar(N)`), `char` (`bpchar(N)`), or `date`. Identity and generated keys, partial indexes, expression indexes and deferred constraints are unsupported. The worker validates and canonicalizes every input key tuple (catching e.g. `03` vs `3`, UUID case/hyphen variants, `bpchar` trailing spaces, `varchar(N)`/`bpchar(N)` length limits, and invalid Gregorian dates) and rejects missing, blank, out-of-range or duplicate tuples before requesting a permit, including duplicates across batches. A table-wide `UPDATE` grant would also permit key changes and fails preflight. Grant `UPDATE` on every non-key column.

The signed job format for this example uses `["publisher","public.paid_orders","Upsert by key","500","Show error","order_id"]` as its DB Output values. Single-key pending journals keep `upsert.key` / `upsert.key_type`; composite-key journals serialize `upsert.keys` / `upsert.key_types`. Existing append jobs keep five fields. Studio permits preview and private Git export. Direct desktop execution and bundled development publishing reject this action. Use the updated Studio and agents throughout the pool before scheduling a keyed job.

A successful run inserts new keys and updates all non-key columns of existing keys. Omitted keys are preserved. The job pins the constraint and index identities while staging. An alteration between staging and publication can block a granted run until reconciled. Schedule one writer per overlapping key range. Distinct run IDs can overwrite each other in commit order and do not implement a source-version ordering rule.

## Provision a dedicated worker

Install the x64 PostgreSQL Unicode ODBC driver on the worker. Linux also requires unixODBC and `libodbc.so.2`. The Linux agent Docker image includes both. Verify the driver name with `odbcinst -q -d` on Linux or `Get-OdbcDriver -Platform '64-bit'` on Windows. Configure the service identity's trusted PostgreSQL CA, for example via `PGSSLROOTCERT`. The agent uses `SSLMode=verify-full` and verifies the server hostname. Only an explicit loopback IP permits `useTls: false` for local testing.

Enroll a separate `db-v1` pool with its own CI certificate, agent identity, volume and binding revision. Set the same scope in the CI, approver, worker and control ledger. Initialize a fresh state directory as the worker identity. For an existing service installation, stop it and set `allow_db` and exactly one private registry setting in its initialized configuration before first enrollment. Do not reassign an active worker volume.

```sh
pipecraft-agent init --root /var/lib/pipecraft-db --agent db01 \
  --tenant acme --environment prod --pool database --binding v1 \
  --endpoint https://control.example.com --allow-db \
  --private-registry-url https://registry.internal.example.com:9444
```

A read-only local registry mount supplied with `--private-registry` also works. Both registry modes restrict a database worker to `db-v1` claims. Provision [the trust files](README.md#provision-and-start) and independent [registry identities](../../tools/agent-control/PRIVATE_REGISTRY.md). The worker must reach the control service via outbound mTLS on TCP 443. The private registry and database endpoints stay on customer-controlled networks.

Create private profile files outside the design repository. The following source example uses the Linux driver name. On Windows use `PostgreSQL Unicode(x64)` if that is the registered name.

```json
{
  "name": "reader",
  "provider": "PostgreSQL",
  "driver": "PostgreSQL Unicode",
  "host": "source.internal.example.com",
  "port": "5432",
  "database": "sales",
  "username": "pc_reader",
  "passwordEnv": "PC_SOURCE_PASSWORD",
  "useTls": true
}
```

Create the second profile with name `publisher`, the destination host and database, login `pc_writer` and a different password variable. Provide both secrets privately to the service identity. Keep the local profiles owner-only. Avoid storing passwords in a design, a release or the scheduler. The private worker rejects bundled connections and uses only local profiles.

```sh
pipecraft-agent bind-connection --config /var/lib/pipecraft-db/agent.json \
  --name reader --file /secure/reader.db.json
pipecraft-agent bind-connection --config /var/lib/pipecraft-db/agent.json \
  --name publisher --file /secure/publisher.db.json
pipecraft-agent serve --config /var/lib/pipecraft-db/agent.json
```

The native supervisor stages database work in an isolated `pipecraft-agent db-stage` child process with a filtered environment (OS/ODBC/TLS essentials plus only the `passwordEnv` variables declared by the job's database bindings) and without access to `trust/client.pem`, `trust/token`, or the control plane. The CSV child process has no database access. Use an isolated service identity, host-level memory and CPU limits and restricted network egress for this pool. The service's local registry cache must be writable when installing newly fetched releases. Never give the worker write access to the upstream private registry.

## Author and verify a job

- Use at most one **DB Input** and one terminal writer. Use a single reviewed `SELECT` against a bounded slice, with a deterministic ordering when it affects the result. SQL batches, comments, DB Row, DB Connection and mixed or multiple outputs are rejected. DB Input can feed a single CSV writer.
- Set an explicit source limit. A value of `0` means the engine cap of 100,000 rows. The reader requests one additional row. For a limit of 1,000 the 1,001st row fails the attempt before a permit. A SQL limit within the query defines the slice itself.
- For **DB Output**, choose the separate publisher binding, the existing destination table, **Append rows** or **Upsert by key**, **Show error** and a batch size from 1 to 10,000. A missing schema defaults to `public`. Every batch shares one transaction.
- Export, sign and independently approve the digest for the database pool. Register only the release reference with the control service. Never substitute a desktop connection bundle for the local bindings.

The worker reads in a repeatable-read, read-only transaction, pins the source and profile hashes and runs the graph once. It checks the target schema, seals the full output and journals the attempt before requesting a permit. On a confirmed grant it checks the destination identity, claims the unique `(run_id, output_id)` receipt, writes the sealed rows and records progress in one PostgreSQL transaction. A fresh connection verifies the evidence before acknowledgement. Writes use synchronous commit. Lock waits are bounded to ten seconds or the configured worker timeout, whichever is shorter. The worker also sets statement and idle-transaction timeouts and checks the elapsed time before each batch and commit. An uncertain commit remains pending for reconciliation.

```sql
SELECT run_id, output_id, binding, release_sha256, output_sha256,
       snapshot_sha256, source_rows, row_count, committed_at
FROM pipecraft.receipts JOIN pipecraft.progress USING (run_id, output_id)
WHERE run_id = 'example-run';
```

The progress marker identifies the completed input slice and its source row count, including rejected rows. It does not implement change data capture or compute the next query's watermark. The receipt covers one run and output. Starting a new run ID for the same slice can deliberately append the rows again.

The database lane uses the desktop engine's string-based cells. A database NULL enters the graph as a blank cell. The publisher writes a blank as SQL NULL only when both the source and destination have scalar declarations. If the distinction between NULL and empty text matters, make it explicit in the reviewed source projection and destination design.

## Recovery and testing

Retain the agent's private state volume, including snapshots, seals and journals, throughout the replay window. A restart consults the scheduler before continuing. A confirmed grant with matching remote evidence can finish without a second insert. A rolled-back transaction can retry from the seal. A conflicting receipt, changed binding, changed destination or uncertain grant blocks publication. A completed local receipt allows verification only. Pause dispatch and reconcile the agent journal, ledger and destination before restoring any of them from backup. Never clear a pending grant to force another attempt.

From the Rust workspace root, run `python -B tools/agent-control/e2e_postgres_publication.py`. The test builds the Linux worker and starts PostgreSQL 16 with TLS, unixODBC, the scheduler, a private registry, CI and an independent approver in disposable containers sharing a loopback network. It checks missing approval, CA rejection, overflow, cancellation, a CSV sink, a lost permit reply, rollback after a failing progress insert, changed source data, binding and schema drift, conflicting evidence and replay without duplicate rows. It also checks keyed updates, disallowed grants, missing and duplicate keys, changed constraints and unchanged PostgreSQL row versions after a replay.

To qualify the installed native driver, run the following on the Windows build host with Docker and OpenSSL available. Linux can use `PIPECRAFT_AGENT="$PWD/target/release/pipecraft-agent" python3 -B tools/agent-control/e2e_native_postgres.py` after building the native binaries.

```powershell
cargo build --locked --release -p pipecraft-agent --bins
$env:PIPECRAFT_AGENT = (Resolve-Path .\target\release\pipecraft-agent.exe).Path
python -B tools/agent-control/e2e_native_postgres.py
```

The native test connects to a disposable PostgreSQL 16 container on a random loopback port with verified TLS. It forces a rollback under a granted permit, removes the source rows, restarts the worker and verifies one receipt and one progress marker for all 1,001 rows. Both fault suites use the scheduler's development ledger and loopback tokens for control and registry traffic. Verify the production mTLS identities, service account and database permissions separately before enabling schedules.
