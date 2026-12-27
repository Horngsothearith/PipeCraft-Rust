# PipeCraft Enterprise system map review

**Verdict.** The original local stack matched the worker and CSV flow in part. It used SQLite and allowed packages and connection metadata to pass through the controller. The new [self-managed pilot](compose.enterprise.yaml) implements the map's control and private release paths separately. The default [development stack](compose.yaml) retains its existing behavior. Choose the enterprise file explicitly for this architecture.

The reference is the supplied **PipeCraft-System-Map.pdf**. This review covers the Rust Studio, native workers, registry and control services. The control blocks in the drawing are logical responsibilities. The catalog and scheduler share a process, and the console uses the same server-side scheduling code and ledger. A browser never receives database credentials.

## Findings by boundary

| Map requirement | Implementation and evidence |
| --- | --- |
| Studio → private Git → private CI | [Private Git export](crates/pipecraft-app/PRIVATE_EXPORT.md) is the default publishing path. It writes one normalized design to a separate checkout. Git review, commit, push and CI checkout remain customer operations. Workspace inputs and saved credentials stay out of the export. Review expressions, SQL and literal settings for sensitive content. |
| Private CI → registry ← independent approval | [Registry](tools/agent-control/PRIVATE_REGISTRY.md) identities separate publishing, approval and reading. The approver checks the CI signature and signs the specific digest, scope, binding and validity window with a different key. The demo automates approval only for the pinned orders fixture. Real deployments need independently controlled keys and a reviewer. |
| Release reference → catalog → PostgreSQL | CI verifies both signatures and submits only the release ID, scope, binding, runtime, digest and validity window. The [PostgreSQL ledger](tools/agent-control/POSTGRES.md) authenticates CI by certificate and enforces scope, expiry and revocation. It has no artifact table. Workers independently verify the package and signed approval. |
| Console, sign-in, run API and scheduler | [Control Center](tools/agent-control/control_center.py) handles roles, sessions, jobs, schedules and audit views. [Scheduling](tools/agent-control/control.py) creates one occurrence per schedule and UTC due time. PostgreSQL serializes short state transitions across services with an advisory lock. Worker execution happens outside those transactions. |
| Outbound mTLS on 443, no inbound dispatch | CI registers and agents poll the control API on TCP 443. Registry traffic stays on the private network on 9444. Only the console has a loopback host port. Control services have no registry or worker volume. A new attempt must obtain its approved files from the configured private registry even if a cached copy exists. |
| Compatible workers and private bindings | [Windows and Linux x64 agents](deploy/agent/README.md) match scope, OS, runtime and binding revision. Retries stay with the assigned agent and volume. Connections and inputs are provisioned locally. The PostgreSQL profile blocks Studio profile and context sync, package transfer and free-text worker failures. Use nonsensitive job names, descriptions and operational identifiers. |
| CSV snapshot → permit → same-volume publish | The [supervisor](crates/pipecraft-agent/src/supervisor.rs) runs a sandboxed CSV child, validates the result and journals sealed output before requesting a grant. [Publication](crates/pipecraft-agent/src/journal.rs) refuses replacement, verifies the final digest and records a local receipt. A grant survives expiry and cancellation. A conflicting receipt stops recovery. |
| Separate database pool → permit → rows and receipt | The [opt-in database path](deploy/agent/DATABASE.md) uses PostgreSQL, a read-only repeatable-read source and a separate writer. It checks the extra row for overflow and stages before the permit. Rows, the slice progress marker and a unique run/output receipt commit together. Recovery checks the receipt before retrying. Only append to a pre-created target is supported for database writes. |

## What was verified

- [Enterprise Compose test](tools/agent-control/e2e_compose.py) with PostgreSQL 16 and real mTLS. The first run, a scheduled occurrence and a manual launch each matched the reference CSV byte for byte with nine paid orders and three rejects. Repeating the schedule request and restarting retained one occurrence and the original receipt. Revoking the worker at the registry prevented publication from its cache.
- The same test checked container networks and mounts, registry audit roles, rejection of package and context uploads and a ledger dump for known private test strings. This checks the tested fields and fixtures. It cannot prove that arbitrary operator-entered text contains no sensitive values.
- [Ledger tests](tools/agent-control/test_postgres_ledger.py) covered competing claims, cancellation versus permits, pinned retries, inactive approvals, schema upgrades and pool isolation. [Native worker tests](tools/agent-control/test_agent.py) covered changed input, altered releases and lost replies. Windows AppContainer and Linux container preflights both ran the offline sample.
- [Database integration tests](tools/agent-control/e2e_postgres_publication.py) used PostgreSQL 16 with verified TLS and unixODBC. The tests covered the 1,001st row, rollback, lost replies, changed inputs, conflicting evidence and replay. The recovery case ended with 1,000 rows, one progress record and one receipt. These fault tests use loopback test identities and SQLite for scheduling. The enterprise CSV test covers the mTLS control path separately.

## Before customer rollout

1. Assign independent Git, signing and approval ownership. The Compose example runs on one trusted Docker host. Its offline bootstrap can access all test volumes. Replace the generated test identities, define key rotation and require human review of real releases.
2. Provision database TLS, backups and recovery. The example uses plaintext PostgreSQL on an isolated internal Docker network. The ledger has a single writer at a time. Hosted high availability and failover have not been qualified. Fence a former primary and reconcile grants against worker journals before resuming a restored ledger.
3. Qualify services under the actual Windows and systemd accounts, including reboots, storage loss and peak concurrency. Enforce host limits for the database pool. The database adapter runs in a monitored thread and does not have the CSV child sandbox. Verify driver versions and permissions on every host.
4. Use a new deployment and perform a shadow run. SQLite history is separate. Pause legacy schedules and reconcile outstanding permits before cutover. A new run ID can intentionally deliver the same input again. Review older development bundles privately and rotate any credentials they contain.

## Reproduce from the Rust workspace

```powershell
cargo build --locked --release -p pipecraft-agent --bins
cargo test --locked --workspace
cargo test --locked -p pipecraft-agent --bin pipecraft-agent host::tests::native_sandbox -- --ignored
python -m pip install -r tools/agent-control/requirements-postgres.txt
$env:PIPECRAFT_AGENT = (Resolve-Path .\target\release\pipecraft-agent.exe).Path
$env:PIPECRAFT_TEST_POSTGRES = "1"
python -B -m unittest discover -s tools/agent-control
python -B tools/agent-control/e2e_compose.py --enterprise
python -B tools/agent-control/e2e_compose.py
python -B tools/agent-control/e2e_postgres_publication.py
```

Run the Docker checks with Linux x86-64 containers and separate temporary storage. The Compose tests create and remove their own projects. For a persistent pilot, use the [startup guide](README.md#run-the-self-managed-enterprise-pilot).
