# PipeCraft Production Operations & PostgreSQL HA Runbook

Concise operator procedures for PKI, key/certificate rotation, synchronous PostgreSQL 16 HA failover, backup/fenced restore, legacy secret auditing, and shadow-run cutover. Run Python tools from `tools/agent-control` with Python 3.10+.

## 1. PKI Provisioning

Keep trust domains strictly separated. Never reuse one key pair or leaf certificate across roles or services.

1. **Offline Root CA & Issuing CAs:**
   - Root CA key stays offline. Issue separate intermediate/signing boundaries (or distinct EKUs/profiles) for infrastructure servers vs client identities.
   - Maintain an independent CA bundle for PostgreSQL server TLS (`sslrootcert`), separate from the client mTLS CA if policy requires.
2. **Server certificates** (SANs must match exact DNS hostnames or IPs; no wildcards across trust boundaries):
   - Control API (`control.internal`)
   - Private Registry (`registry.internal`)
   - Operator Console (`console.internal`)
   - PostgreSQL primary & standbys (`ledger-a.internal`, `ledger-b.internal`)
3. **Client certificates** (one unique leaf cert per identity and scope):
   - CI publisher (`allow-ci` on Control API + `allow-ci` on Private Registry)
   - Independent approver (`allow-approver` on Private Registry only; never enrolled on Control API)
   - Workers (`allow` on Control API + `allow-agent` on Private Registry with pinned binding)
4. Store private keys owner-only (`0600` on POSIX; restricted service ACL on Windows). Never commit keys, DSNs, or `passfile` credentials to Git.

## 2. Zero-Downtime Signing Key Rotation

Ed25519 release (`release.pub`) and approval (`approval.pub`) keys must remain distinct and rotate with an overlapping dual-trust window:

1. Generate the new Ed25519 key pair on the designated signing host (CI for release key, independent approver for approval key). Keep the private key isolated.
2. Update every verifier's trust bundle using `pipecraft-agent trust-keys` (check `pipecraft-agent trust-keys --help` for the installed build's exact flags) to trust **both** the current and new public keys.
3. Verify every CI, approver, and worker node has reloaded/validated the dual-key trust state via `pipecraft-agent service-check`.
4. Switch CI signing (or approver signing) to the new private key. Wait for all previously signed in-flight releases/approvals to finish or be re-signed and re-approved under the new key.
5. Remove the retired public key with `pipecraft-agent trust-keys` and archive it securely for historical audit only.

## 3. TLS Certificate Rotation

- **Control API client certs (CI / workers):** Issue a new leaf cert, then re-run `control.py --db @ledger.dsn allow-ci ... --client-cert ci-new.crt` or `allow --agent <name> ... --client-cert worker-new.crt` for the same identity and scope. Restart the client with the new cert/key pair. Old fingerprint stops authenticating immediately.
- **Private Registry client certs:** Re-run `private_registry.py --root <root> allow-ci|allow-approver|allow-agent ... --client-cert <new.crt>` for the same principal and scope, then restart the client.
- **Server certs (Control API / Console / Registry):** Replace cert+key atomically (0600) and perform a rolling restart across replicas behind the TLS pass-through/load balancer.
- **PostgreSQL server certs:** Replace `server.crt`/`server.key` on standby first, then primary, and run `SELECT pg_reload_conf();`. Confirm active TLS sessions via `SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();`. Rotate CA bundles with both old and new roots present before flipping leaf certs.

## 4. Synchronous HA Failover & Fencing

1. Deploy `postgresql-ha.conf` and `pg_hba-ha.conf` after replacing placeholders (`archive_command`, `synchronous_standby_names`, TLS paths, and exact `/32` CIDRs). Initialize clusters with `initdb --data-checksums`.
2. **Pre-failover check:** Confirm `synchronous_standby_names` is active and the target standby is caught up (`pg_stat_replication` shows `sync_state = 'sync'` and zero replay lag).
3. **Fence the old primary first:** Isolate network access / STONITH the old primary at the infrastructure level. If reachable during planned switchover, replace `ledger_app` entries in `pg_hba-ha.conf` with `reject`, run `SELECT pg_reload_conf();`, and terminate active `ledger_app` backends.
4. Promote the verified synchronous standby (`SELECT pg_promote(wait => true);`). Never run two writable primaries with the same `PIPECRAFT_AUTHORITY_ID`.
5. Point DNS/multi-host DSNs (`host=ledger-a.internal,ledger-b.internal`) at the new primary and verify:

```sh
PIPECRAFT_PRODUCTION=1 PIPECRAFT_AUTHORITY_ID=<current-32-hex> \
  python3 -B control.py --db @/control/ledger.dsn ready
```

If WAL continuity is uncertain, **do not** reopen dispatch; execute Section 5 instead.

## 5. WAL Archiving, Backup & Fenced Restore

### Encrypted backup & verification

Configure `archive_command` in `postgresql-ha.conf` to push WAL segments to encrypted off-cluster storage (e.g., object storage with immutability/versioning). Never leave `archive_command = '/bin/false'` in production.

Take a logical base dump and authority/volume manifest without exposing secrets in argv:

```sh
PIPECRAFT_PRODUCTION=1 PIPECRAFT_AUTHORITY_ID=<current-32-hex> \
  python3 -B backup_restore.py backup --db @/control/ledger.dsn --out-dir /secure/backups/2026-12-27

python3 -B backup_restore.py verify --manifest /secure/backups/2026-12-27/manifest.json
```

Store `manifest.json`, the `.dump`, and `.dump.sha256` encrypted off-cluster alongside private registry backups, worker journals/receipts, and destination database backups.

### Fenced restore

1. Stop all Control API, scheduler, console, and worker services (including auto-restart units). Fence the old primary completely.
2. Restore the dump + WAL archive to a new isolated PostgreSQL primary (keep `PIPECRAFT_AUTHORITY_ID` out of all API/console replicas until Step 5).
3. Generate a **new** 32-hex authority ID (`python3 -c "import secrets; print(secrets.token_hex(16))"`).
4. On every stopped worker (including revoked/offline pinned volumes), run `reconcile_inventory.py` as the worker service account (passing `--database-records` for `db-v1` workers):

```sh
python3 -B reconcile_inventory.py --root /var/lib/pipecraft-agent \
  --authority-id <NEW_ID> --output /secure/inventory/worker-01.json
```

5. Execute the fenced restore orchestration (`fence-restore` -> `resume-dispatch --reconciled` -> `ready`). If any inventory mismatches or lacks a grant, dispatch stays held and the command exits non-zero:

```sh
PIPECRAFT_PRODUCTION=1 PIPECRAFT_AUTHORITY_ID=<NEW_ID> \
  python3 -B backup_restore.py reconcile --db @/control/ledger-new.dsn \
  --previous-authority <OLD_ID> \
  --inventory /secure/inventory/worker-01.json \
  --inventory /secure/inventory/worker-02.json
```

6. Only after `ready: true`, roll out `<NEW_ID>` and the new DSN to Control API/console replicas, ensure the old authority remains isolated, and restart workers.

## 6. Legacy Secret Audit

Before decommissioning legacy workspaces, bundles, or SQLite control files, run the offline read-only audit (never follows symlinks, never prints secret values; exit `0` clean, `2` findings, `1` error):

```sh
python3 -B audit_legacy.py \
  --workspace /path/to/legacy-workspace \
  --bundle-dir /path/to/release-bundle \
  --sqlite-db /path/to/legacy/control.db \
  --json
```

Remediate every `high` finding (DPAPI `protectedPassword`, plaintext passwords, bundled `connections.json`, private keys, `pcu_` or `.token` files, `.env` secrets, embedded URI/`password=` credentials, enabled `auth='token'` agents, `system_secrets` rows, and `committing` runs) and rotate any credential that ever touched plaintext or a bundle.

## 7. Shadow-Run Cutover Gate

Quiesce legacy schedules and wait for all `running`/`committing` runs to drain, then run the cutover gate (exit `0` ready, `2` blockers, `1` error):

```sh
PIPECRAFT_PRODUCTION=1 PIPECRAFT_AUTHORITY_ID=<current-32-hex> \
  python3 -B cutover_check.py \
  --legacy-db /path/to/legacy/control.db \
  --target-db @/control/ledger.dsn \
  --registry-root /var/lib/pipecraft-registry \
  --compare-csv /secure/shadow/legacy-orders.csv /secure/shadow/prod-orders.csv \
  --min-approval-days 7 \
  --json
```

Proceed to production traffic only when `cutover_check.py` exits `0` (`"ready": true`), confirming:
- Legacy SQLite has 0 enabled schedules and 0 `running`/`committing` runs.
- Target PostgreSQL ledger is in production mode, `ready`, not held, not `restore_pending`, has >= 1 enabled admin, 0 enabled `auth='token'` agents, active releases with > 7 days remaining approval validity, and online non-draining workers matching every active release scope.
- Private registry has 0 enabled token principals, 0 `has_connections=1` releases, and passes SQLite + blob SHA-256 integrity checks.
- Shadow-run CSV outputs match byte-for-byte with identical header and row counts (no row values are printed).
