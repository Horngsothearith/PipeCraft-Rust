# PipeCraft Private Registry

Standalone immutable signed-release store implementing the **Private registry** node from the PipeCraft Enterprise architecture with **three role-separated mTLS identities**:

| Role | Direction | Allowed operations |
| --- | --- | --- |
| `ci` | Private CI & signing → Private registry | `POST /releases/<digest>` (write-once publish of `project.flow.json`, `release.json`, optional `connections.json`), `GET /releases`, `GET /releases/<digest>` (metadata) |
| `approver` | Independent approver → Private registry | `GET /releases`, `GET /releases/<digest>`, `GET /releases/<digest>/<project.flow.json\|release.json\|connections.json>`, `PUT /releases/<digest>/approval.json` (monotonic scope-pinned promotion) |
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

```text
# 1. CI publishes signed release (no approval required yet)
pipecraft-agent publish-private --config ci/agent.json --digest <DIGEST> --from ci/registry/<DIGEST> --registry-url https://registry:9444

# 2. Independent approver fetches CI-signed files, verifies release signature, signs & pushes approval.json
pipecraft-agent approve --config approver/agent.json --digest <DIGEST> --key approver/private.key --registry-url https://registry:9444

# 3. Worker initialized with --private-registry-url fetches approved bundles on claim
pipecraft-agent init --root worker --agent worker-01 --endpoint https://control --private-registry-url https://registry:9444
```

## Local development mode (loopback only)

For isolated testing on `127.0.0.1`, pass `--dev-loopback` to `serve` and enroll identities with `--token-file`. HTTPS mode rejects bearer tokens and `Authorization` headers.

## Tests

```text
python -B -m unittest -v test_private_registry
```
