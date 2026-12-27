# PipeCraft agent service

Each CSV installation runs one native supervisor and launches one isolated, short-lived runner per attempt. Windows and Linux nodes can share a control endpoint and pool. Give each node its own agent ID, mTLS identity and local state volume. Never clone a live state directory onto another node.

For the enterprise pilot use the [PostgreSQL controller](../../tools/agent-control/POSTGRES.md) on HTTPS port 443 and a separate [private registry](../../tools/agent-control/PRIVATE_REGISTRY.md). The examples below configure a CSV worker. For a dedicated [PostgreSQL data worker](DATABASE.md), use a separate pool and add `--allow-db` on Linux or `-AllowDb` on Windows. That adapter runs in a monitored supervisor thread and requires its own restricted service identity and database permissions.

## Docker Compose

The [Docker guide](docker/README.md) covers the single-command local stack and connecting a standalone Linux worker to an existing HTTPS controller. From the Rust workspace root, run `docker compose up -d --build --wait` for the local stack.

## Prepare a node

Build both binaries together on the target OS with `cargo build --locked --release -p pipecraft-agent --bins`. Use a trusted build directory or an authenticated release. Keep `pipecraft-agent` and `pipecraft-runner` together, with the `.exe` extension on Windows. Use a local, durable filesystem and reserve space for snapshots, temporary outputs and recovery journals. The agent must not be able to update its installed binaries.

The examples use illustrative IDs, an example HTTPS origin and binding revision `v1`. Match these values to the control plane. Use the offline preflight first. It validates the arguments and runs a signed synthetic export in disposable state without contacting the endpoint. Both installers refuse to replace an existing installation or start service before provisioning.

### Linux x86-64

Use a distribution compatible with the built binaries. The runner needs Linux 5.13 or newer with Landlock ABI 1 or higher enabled in the active LSM list, seccomp BPF, `PR_SET_NO_NEW_PRIVS`, and `close_range(CLOSE_RANGE_CLOEXEC)`. A missing restriction fails the launch. No privileged container, kernel capabilities or relaxed seccomp profile is needed on a host that allows these operations. Service installation also needs systemd, `systemd-analyze` and `useradd`. `--private-registry-url` is required; adding `--allow-db` also checks for the `PostgreSQL Unicode` ODBC driver and `odbcinst`.

```sh
sh deploy/agent/install-linux.sh --check --private-registry-url https://registry.internal.example.com:9444 target/release linux01 https://control.example.com acme prod batch v1
sudo sh deploy/agent/install-linux.sh --private-registry-url https://registry.internal.example.com:9444 target/release linux01 https://control.example.com acme prod batch v1
```

The installer creates a dedicated `pipecraft-agent` account, installs binaries under `/opt/pipecraft-agent`, validates the systemd unit with `systemd-analyze verify`, and creates private state at `/var/lib/pipecraft-agent`. The hardened `Type=notify` unit runs `pipecraft-agent service`, sets `PIPECRAFT_PRODUCTION=1` and `RAYON_NUM_THREADS=2`, applies strict sandboxing (`MemoryHigh=1536M`, `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`, `TasksMax=128`, `LimitNOFILE=1024`, `OOMPolicy=kill`), and reports `READY=1` only after `service-check` passes. Configuration, trust, connections and input are read-only under systemd. The local registry cache must be writable. Give the worker read access only on the upstream registry. Keep `sealed/` and `output/` on one mount for atomic rename. Restart `pipecraft-agent.service` after replacing the read-only bind mount for `agent.json`. For a database pool, supply `PGSSLROOTCERT` and database password variables privately to the service identity via a root-owned systemd drop-in or `EnvironmentFile` readable only by root.

For a Docker Desktop check, copy the Linux pair to native container storage and keep state there. Windows bind mounts can give Landlock unstable inode identities and cause permission failures. This command tests the pair from the current directory without a network or an installed service.

```sh
docker run --rm --network none --user 1001:1001 \
  --mount "type=bind,src=$PWD,dst=/source,readonly" debian:bookworm-slim \
  sh -ec 'cp /source/pipecraft-agent /source/pipecraft-runner /tmp/
          chmod 755 /tmp/pipecraft-agent /tmp/pipecraft-runner
          /tmp/pipecraft-agent demo --root /tmp/offline'
```

### Windows x64

Use 64-bit Windows 10 or later or Windows Server 2016 or later with NTFS, AppContainer, Job Objects and Windows PowerShell 5.1 or PowerShell 7. Keep the Windows network isolation services and firewall enabled. Do not add a loopback exemption for the runner. Use the second command from an elevated PowerShell session.

```powershell
$node = @{
    Binaries = '.\target\release'
    Agent = 'win01'
    Endpoint = 'https://control.example.com'
    PrivateRegistryUrl = 'https://registry.internal.example.com:9444'
    Tenant = 'acme'
    Environment = 'prod'
    Pool = 'batch'
    Binding = 'v1'
}
.\deploy\agent\install-windows.ps1 @node -CheckOnly
.\deploy\agent\install-windows.ps1 @node
```

The installer registers `PipeCraftAgent` with the Service Control Manager under the virtual account `NT SERVICE\PipeCraftAgent`, requires `-PrivateRegistryUrl` (and checks for the 64-bit PostgreSQL Unicode ODBC driver when `-AllowDb` is set), restricts service privileges to `SeChangeNotifyPrivilege`, scopes `PIPECRAFT_PRODUCTION=1` and `RAYON_NUM_THREADS=2` to the service's own `Environment` registry value, and accepts preshutdown notifications (`SERVICE_ACCEPT_PRESHUTDOWN`). At startup `pipecraft-agent service` verifies its own `NT SERVICE\PipeCraftAgent` SID, attaches a service-wide Job Object (2 GiB commit, 2 active processes covering the DB thread and nested CSV runner, 50% hard CPU cap), and runs `service-check` before reporting `SERVICE_RUNNING`. Binaries live under `%ProgramFiles%\PipeCraftAgent` and private state under `%ProgramData%\PipeCraftAgent`. The account has read access to configuration and trust, read/write access on `.agent.lock`, modification rights on runtime directories, and full control under `work` so it can set the per-attempt ACLs and low integrity labels. For a database pool, add `PGSSLROOTCERT` and database password variables to the service-scoped `Environment` value (never the machine environment).

The preflight runs under the invoking account. Qualify the actual service identity with an approved synthetic job after starting the service. Its profile and local policy must permit creation and deletion of AppContainer profiles. Check the Windows System event log for service startup errors. Do not substitute an Administrator service account or disable isolation when troubleshooting.

## Provision and start

1. Register the node, its scope and the generated `volume.id` with the intended control deployment. Use an HTTPS origin without a path, query or embedded credentials.
2. Place the control CA certificate in `trust/ca.pem`, and the node certificate chain and private key in `trust/client.pem`. Keep each file under 64 KiB. Restrict them to administrators and the service account. Use mode 0600 owned by `pipecraft-agent` on Linux. On Windows copy the files into the protected directory so they inherit its ACL.
3. Place the two distinct raw Ed25519 public keys in `trust/release.pub` and `trust/approval.pub`. Keep both signing private keys off the worker. Include the registry CA in the trust bundle and enroll the worker certificate in the registry for the same scope and binding. Each new attempt retrieves its approved release by digest. Stage any local inputs before queuing work. Run staging commands on Linux as `pipecraft-agent` outside systemd so private files remain readable by the service.
4. Run the offline preflight (`pipecraft-agent service-check --config /var/lib/pipecraft-agent/agent.json` on Linux or `pipecraft-agent.exe service-check --config C:\ProgramData\PipeCraftAgent\agent.json` on Windows) while the service is stopped. It validates provisioning, key separation, trust files, mTLS client construction, database profiles/CA (when `allow_db` is enabled) and the sandboxed runner without contacting any endpoint.
5. Enable the service, dispatch a signed test release and verify its output and receipt. A running service alone does not prove enrollment, mutual TLS or runner isolation.

To qualify an installed service across an operator-controlled restart or reboot (read-only checks of service account, process limits, hardening settings, config hash, pinned volume, invocation/boot boundary and immutable receipt), run `deploy/agent/qualify-service.py`:

```sh
python3 deploy/agent/qualify-service.py capture --run-id orders-check --phase published --report before.json
# Restart the service or reboot the host, then:
python3 deploy/agent/qualify-service.py verify --after restart --report before.json
```

Use `--after reboot` after a host reboot, `--digest <hex> --output-file <name.csv>` for custom CSV qualification jobs, or `--mode db --database-records /secure/destination.json` for database workers.

For safe in-place upgrades with automatic rollback on `service-check` failure (stop the service first; state directories are never modified and the service is not auto-started):

```sh
sh deploy/agent/install-linux.sh --check --upgrade target/release
sudo sh deploy/agent/install-linux.sh --upgrade target/release
```

```powershell
.\deploy\agent\install-windows.ps1 -Binaries .\target\release -Upgrade -CheckOnly
.\deploy\agent\install-windows.ps1 -Binaries .\target\release -Upgrade
```

For zero-downtime Ed25519 signing key rotation (1–4 concatenated raw 32-byte keys per role, strictly disjoint across roles), use `pipecraft-agent trust-keys --config <agent.json> --role release|approval --action list|add|remove [--public <key.pub>]` (add new key → sign/approve with new key → remove old key).

On a build host with Docker, run `python -B tools/agent-control/e2e_linux_service.py` to exercise `systemd-analyze verify`, `install-linux.sh --check --allow-db`, `install-linux.sh --check --upgrade`, `service-check`, interrupted-grant `SIGKILL` recovery and clean `SIGTERM` restarts in an isolated `--network none` container.

```sh
sudo systemctl enable --now pipecraft-agent.service
systemctl status pipecraft-agent.service
sudo journalctl -u pipecraft-agent.service -n 50
sudo systemctl stop pipecraft-agent.service
```

```powershell
Set-Service -Name PipeCraftAgent -StartupType Automatic
Start-Service -Name PipeCraftAgent
Get-Service -Name PipeCraftAgent
Stop-Service -Name PipeCraftAgent
```

Use the last command in each example only when stopping the node. For upgrades, stop the service, preserve the complete state volume, replace the matched binary pair as an administrator, run preflight again, then restart. Reconcile any pending journal before deleting state. Never run a second supervisor against the same directory.

## Containment checks

Linux uses an unprivileged Landlock filesystem policy, an x86-64 seccomp syscall allowlist and process limits. It permits read-only runtime libraries, attempts and inputs, writes to the output directory and two reserved bookkeeping files, and threads within the runner. Windows uses a fresh capability-free AppContainer, a private executable copy, scoped NTFS grants and a one-process Job Object. No supervisor environment or credential handles are intentionally passed to either runner. Windows creates and removes the per-run profile during normal execution. An abrupt machine or supervisor failure can leave a profile or attempt behind. Review leftovers after recovery.

The configured memory limit applies to Linux virtual address space or Windows job commit. Wall-clock deadlines and service stops terminate and reap the worker. No unrestricted fallback is provided. This sandbox is designed for the bundled runner and validated CSV plans. Do not install third-party executables or provide confidential files that are world-readable or readable by all Windows application packages.

On a native build host with Rust and its system linker, run the optional confinement test below. It compiles a disposable probe, checks file isolation, loopback denial, process and memory limits, row-output creation, timeout and cancellation. The test listener binds only to loopback.

```sh
cargo test --locked -p pipecraft-agent --bin pipecraft-agent host::tests::native_sandbox -- --ignored
```
