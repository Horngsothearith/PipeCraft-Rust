# PipeCraft Private Registry

The private registry stores signed designs by digest inside the customer network. Use a separate mTLS identity for each role.

| Role | Direction | Allowed operations |
| --- | --- | --- |
| `ci` | Private CI & signing → Private registry | `POST /releases/<digest>` publishes the immutable `project.flow.json` and `release.json` pair. CI may list and inspect metadata. |
| `approver` | Independent approver → Private registry | List and inspect releases, fetch the signed pair and `PUT /releases/<digest>/approval.json` for the approved scope and binding. |
| `agent` | Agent pools (Windows / Linux) → Private registry | `GET /releases/<digest>` and `GET /releases/<digest>/<file>` **only** when an active, unexpired approval matches the agent's enrolled `(tenant, environment, pool, binding)` |

The registry holds **no signing private keys** and **no control-plane ledger**. Both Ed25519 signatures (release + approval) are verified locally by `pipecraft-agent` against its trust roots (`trust/release.pub` and `trust/approval.pub`).

## Quick start (mTLS HTTPS)

```text
python private_registry.py --root /var/lib/pipecraft-registry init
python private_registry.py --root /var/lib/pipecraft-registry allow-ci --name ci-01 --tenant acme --environment prod --pool batch --client-cert ci.crt
python private_registry.py --root /var/lib/pipecraft-registry allow-approver --name approver-01 --tenant acme --environment prod --pool batch --client-cert approver.crt
python private_registry.py --root /var/lib/pipecraft-registry allow-agent --name worker-01 --tenant acme --environment prod --pool batch --binding v1 --client-cert worker.crt
python private_registry.py --root /var/lib/pipecraft-registry serve --host 0.0.0.0 --port 9444 --ca ca.pem --cert server.pem --key server.key
```

## Agent & CI CLI workflow

Give each identity separate state. Provide the CA bundle in `trust/ca.pem`, the two distinct public keys in `trust/release.pub` and `trust/approval.pub`, and the client chain plus private key in the corresponding `trust/ci.pem`, `trust/approver.pem` or `trust/client.pem`. Enroll CI and the worker on the [control service](POSTGRES.md) too. The registry and control endpoints must have different origins. The mTLS registry refuses bundled connections. Resolve profiles locally on the assigned worker.

Initialize each state on its own host, then provision its trust files. Substitute the digest returned by `pack` for `DIGEST` in subsequent commands.

```text
pipecraft-agent init --root ci --agent ci-01 --endpoint https://control --private-registry-url https://registry:9444 --tenant acme --environment prod --pool batch --binding v1
pipecraft-agent init --root approver --agent approver-01 --private-registry-url https://registry:9444 --tenant acme --environment prod --pool batch --binding v1
pipecraft-agent init --root worker --agent worker-01 --endpoint https://control --private-registry-url https://registry:9444 --tenant acme --environment prod --pool batch --binding v1

# CI checks out the reviewed design, signs it and publishes only to the registry.
pipecraft-agent pack --config ci/agent.json --project designs/orders/project.flow.json --key ci/release.key
pipecraft-agent publish-private --config ci/agent.json --digest DIGEST --from ci/registry/DIGEST --registry-url https://registry:9444

# The independent reviewer approves the exact digest.
pipecraft-agent approve --config approver/agent.json --digest DIGEST --key approver/approval.key --registry-url https://registry:9444

# Hand back only approver/registry/DIGEST/approval.json to CI in approved/.
pipecraft-agent register-private --config ci/agent.json --digest DIGEST --from ci/registry/DIGEST --approval-dir approved --release-id orders-v1

# The worker polls for claims and retrieves the approved files privately.
pipecraft-agent serve --config worker/agent.json
```

The registry enforces role, scope, digest and approval-window checks. CI verifies both signatures before registering metadata. Workers verify both again before execution. A fresh attempt needs registry access even if the digest was previously cached.

## Production mode

Set `PIPECRAFT_PRODUCTION=1` (configured by default in `compose.registry.yaml`). Production mode enforces mTLS-only identities, refuses `--dev-loopback` and `--token-file`, refuses to start if any enabled token principal exists or any stored release has bundled connections (`has_connections=1`), requires an already-initialized registry database, re-verifies principal status/role/scope/binding/fingerprint inside every data transaction, uses `PRAGMA synchronous=FULL` with no replacing-rename fallback, and drains active requests on `SIGTERM`.

Additional operations:
- **Revoke an approval:** `DELETE /releases/<digest>/approvals/<binding>` (authenticated `approver` in the matching scope) or CLI `private_registry.py --root ... revoke-approval --digest <hex> [--tenant --environment --pool --binding]`.
- **Integrity scrub:** `private_registry.py --root ... verify` checks every release and approval file on disk against `registry.db` hashes, rejects symlinks/hardlinks, and flags orphaned files under `blobs/`.
- **Healthcheck & metrics:** `compose.registry.yaml` runs `deploy/agent/docker/registry_health.py` (supporting `--prometheus`) to verify TCP `9444`, TLS expiry within 30 days, integrity, and production invariants.
- **SIEM audit output:** set `PIPECRAFT_AUDIT_STDOUT=1` or `PIPECRAFT_AUDIT_LOG` for compact JSON lines containing safe operational fields only.

## Local development mode (loopback only)

For isolated testing on `127.0.0.1`, pass `--dev-loopback` to `serve` and enroll identities with `--token-file`. HTTPS mode rejects bearer tokens and `Authorization` headers.

## Tests

```text
python -B -m unittest -v test_private_registry
```
