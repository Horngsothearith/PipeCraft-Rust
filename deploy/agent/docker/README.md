# PipeCraft agent with Docker Compose

Use Docker Desktop in Linux container mode or a Linux x86-64 host with Docker Engine 25+ and Compose 2.20.2+ with BuildKit. The runner needs Landlock, seccomp and `close_range` on the Docker host kernel. ARM emulation is unsupported. No host Rust, Python, OpenSSL or systemd installation is needed.

Run the commands from the folder containing `compose.yaml`. For the Docker ZIP, extract the entire folder first. The ZIP includes the matched Linux binaries. The source checkout compiles them with Cargo inside Docker.

## Start a local worker and Control Center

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

1. Copy `worker.env.example` to `.env`. Set a unique `PIPECRAFT_AGENT_ID`, the controller's HTTPS origin, tenant, environment, pool and binding. For a host controller, use `https://host.docker.internal:9443` if it listens on a Docker-reachable interface and its certificate covers that hostname. Inside a container, `localhost` is the container itself.
2. On the controller, enroll the agent ID and matching scope with its public client certificate. The controller pins the new volume ID on first registration. Use a separate ID, certificate and Compose project (`-p`) for each worker.
3. Set `PIPECRAFT_PROVISION_DIR` to a dedicated private folder readable by container UID 10001. The default is `./provision`. Supply only the following worker files. Keep the CA private key and both signing private keys off the worker.

```text
provision/
  trust/
    ca.pem             control CA certificate
    client.pem         worker certificate chain followed by its private key, PEM
    release.pub        raw 32-byte Ed25519 release public key
    approval.pub       distinct raw 32-byte Ed25519 approval public key
  releases/            optional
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

This project has its own volume and publishes no ports. At each start, it reads trust files from the read-only provision folder, verifies and imports each supplied release, and stages closed `*.csv` files before polling.

Stop the worker with `docker compose -f compose.agent.yaml down` before replacing these files, then start it again. Remove expired bundles from the provision folder before startup. Removing a provision file leaves its previously imported copy in state. Use the agent's revocation settings to block installed digests.

## Checks and troubleshooting

- The worker health check confirms the supervisor is running after sandbox preflight. Verify **Online** in Control Center or a recent `last_seen` on the controller before dispatching jobs. A retry in the logs can indicate a certificate, endpoint or enrollment mismatch.
- If preflight fails, verify kernel support for the sandbox on the Docker host. The worker needs no added capabilities, privileged mode or special seccomp profile.
- Keep the entire state on its named Linux volume. Windows bind mounts are suitable for the read-only provision folder. Never run two supervisors against one volume or change the assignment of an unreconciled worker.
- Retrieve a standalone result with `docker compose -f compose.agent.yaml cp agent:/state/output/RUN_ID/FILE.csv ./FILE.csv`. Its publication receipt lives at `/state/journal/RUN_ID.receipt.json`.
