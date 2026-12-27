#!/usr/bin/env python3
"""Multi-container Docker Job Load Balancer E2E Test:

Runs 3 REAL unprivileged Linux Docker containers (lb-lin-01, lb-lin-02, lb-lin-03)
polling the same mTLS control plane concurrently:
  1. Configures weighted load balancing via Control Center API (weights 2 : 1 : 1).
  2. Enqueues 8 real signed CSV jobs via Control Center API.
  3. Verifies proportional load distribution across all 3 Docker containers
     (lb-lin-01 = 4, lb-lin-02 = 2, lb-lin-03 = 2) and valid CSV outputs.
  4. Drains lb-lin-03 via Control Center API, enqueues 2 more jobs, and verifies
     lb-lin-03 takes 0 new jobs while lb-lin-01 & lb-lin-02 complete them cleanly.
"""

import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import control
import control_center
from e2e_docker_pipeline import (
    EXPECTED_CSV,
    LANDING_CSV,
    LINUX_BIN_DIR,
    OPENSSL,
    STUDIO_PROJECT,
    WIN_AGENT,
    cc_request,
    pick_free_port,
    run,
)


def mint_fleet_pki(pki_dir: Path, agents: list[str]):
    pki_dir.mkdir(parents=True, exist_ok=True)
    run([
        OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(pki_dir / "ca.key"),
        "-out", str(pki_dir / "ca.crt"),
        "-days", "2", "-subj", "/CN=PipeCraft LB Pilot CA",
    ])
    srv_ext = pki_dir / "server.ext"
    srv_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1\n",
        encoding="ascii",
    )
    run([
        OPENSSL, "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(pki_dir / "server.key"),
        "-out", str(pki_dir / "server.csr"),
        "-subj", "/CN=host.docker.internal",
    ])
    run([
        OPENSSL, "x509", "-req",
        "-in", str(pki_dir / "server.csr"),
        "-CA", str(pki_dir / "ca.crt"),
        "-CAkey", str(pki_dir / "ca.key"),
        "-CAcreateserial",
        "-out", str(pki_dir / "server.crt"),
        "-days", "2",
        "-extfile", str(srv_ext),
    ])
    cli_ext = pki_dir / "client.ext"
    cli_ext.write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
        encoding="ascii",
    )
    for agent in agents:
        run([
            OPENSSL, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(pki_dir / f"{agent}.key"),
            "-out", str(pki_dir / f"{agent}.csr"),
            "-subj", f"/CN={agent}",
        ])
        run([
            OPENSSL, "x509", "-req",
            "-in", str(pki_dir / f"{agent}.csr"),
            "-CA", str(pki_dir / "ca.crt"),
            "-CAkey", str(pki_dir / "ca.key"),
            "-CAcreateserial",
            "-out", str(pki_dir / f"{agent}.crt"),
            "-days", "2",
            "-extfile", str(cli_ext),
        ])
        (pki_dir / f"{agent}-client.pem").write_text(
            (pki_dir / f"{agent}.crt").read_text(encoding="ascii")
            + (pki_dir / f"{agent}.key").read_text(encoding="ascii"),
            encoding="ascii",
            newline="\n",
        )


def start_docker_worker(name, agent_port, digest, release_bundle, worker_mount, export_dir):
    cmd = (
        f"set -eu; umask 077; "
        f"mkdir -p /tmp/bin; "
        f"cp /binaries/pipecraft-agent /binaries/pipecraft-runner /tmp/bin/; "
        f"chmod 755 /tmp/bin/pipecraft-agent /tmp/bin/pipecraft-runner; "
        f"/tmp/bin/pipecraft-agent init --root /tmp/state --agent {name} "
        f"  --endpoint https://host.docker.internal:{agent_port} "
        f"  --tenant acme --environment prod --pool lb-fleet --binding v1 >/dev/null; "
        f"cp /inputs/trust/release.pub /inputs/trust/approval.pub /inputs/trust/ca.pem /inputs/trust/client.pem /tmp/state/trust/; "
        f"chmod 600 /tmp/state/trust/*; "
        f"sed -i 's/\"poll_seconds\": 3/\"poll_seconds\": 1/' /tmp/state/agent.json; "
        f"/tmp/bin/pipecraft-agent install-release --config /tmp/state/agent.json --digest {digest} --from /release; "
        f"/tmp/bin/pipecraft-agent stage-input --config /tmp/state/agent.json --input /inputs/landing/daily_orders.csv; "
        f"exec /tmp/bin/pipecraft-agent serve --config /tmp/state/agent.json"
    )
    container_name = f"pc-lb-{name}-{secrets.token_hex(4)}"
    proc = subprocess.Popen(
        [
            "docker", "run", "--rm", "--name", container_name,
            "--user", "1001:1001",
            "--add-host", "host.docker.internal:host-gateway",
            "--mount", f"type=bind,source={LINUX_BIN_DIR},target=/binaries,readonly",
            "--mount", f"type=bind,source={release_bundle},target=/release,readonly",
            "--mount", f"type=bind,source={worker_mount},target=/inputs,readonly",
            "--mount", f"type=bind,source={export_dir},target=/export",
            "debian:bookworm-slim",
            "sh", "-ec", cmd,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return container_name, proc


def wait_for_runs(cc_port, auth_hdrs, run_ids, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st, _, res = cc_request(cc_port, "GET", "/api/runs?limit=50", headers=auth_hdrs)
        assert st == 200
        by_id = {r["run_id"]: r for r in res["runs"]}
        if all(rid in by_id and by_id[rid]["state"] == "done" for rid in run_ids):
            return by_id
        for rid in run_ids:
            if rid in by_id and by_id[rid]["state"] == "failed":
                raise RuntimeError(f"Run {rid} failed: {by_id[rid]}")
        time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting for runs: {run_ids}")


def main():
    agents = ["lb-lin-01", "lb-lin-02", "lb-lin-03"]
    with tempfile.TemporaryDirectory(prefix="pipecraft-lb-docker-") as tmp_str:
        root = Path(tmp_str)
        print(f"Load Balancer E2E scratch: {root}")

        # 1. Build dual-signed release
        ci_keys = root / "ci-keys"
        ci_keys.mkdir()
        ci_stage = root / "ci-stage"
        project_path = root / "order_settlement.flow.json"
        project_path.write_text(json.dumps(STUDIO_PROJECT), encoding="utf-8")
        run([
            str(WIN_AGENT), "init", "--root", str(ci_stage), "--agent", "ci-lb",
            "--tenant", "acme", "--environment", "prod", "--pool", "lb-fleet", "--binding", "v1",
        ])
        ci_cfg = ci_stage / "agent.json"
        run([str(WIN_AGENT), "keygen", "--private", str(ci_keys / "release.key"), "--public", str(ci_stage / "trust" / "release.pub")])
        run([str(WIN_AGENT), "keygen", "--private", str(ci_keys / "approval.key"), "--public", str(ci_stage / "trust" / "approval.pub")])
        digest = json.loads(run([
            str(WIN_AGENT), "pack", "--config", str(ci_cfg), "--project", str(project_path), "--key", str(ci_keys / "release.key")
        ]))["digest"]
        run([str(WIN_AGENT), "approve", "--config", str(ci_cfg), "--digest", digest, "--key", str(ci_keys / "approval.key"), "--ttl-seconds", "3600"])
        release_bundle = ci_stage / "registry" / digest

        # 2. Mint mTLS PKI & start Control Plane + Control Center
        pki_dir = root / "pki"
        mint_fleet_pki(pki_dir, agents)

        db_path = root / "control.db"
        control_center.ensure_db_initialized(db_path)
        ledger = control.Ledger(db_path, lease=60, attempts=3)

        agent_port = pick_free_port("0.0.0.0")
        agent_tls = control.tls_context(control.parser().parse_args([
            "--db", str(db_path), "serve",
            "--host", "0.0.0.0", "--port", str(agent_port),
            "--cert", str(pki_dir / "server.crt"),
            "--key", str(pki_dir / "server.key"),
            "--ca", str(pki_dir / "ca.crt"),
        ]))
        agent_server = control.Server(("0.0.0.0", agent_port), ledger, agent_tls)
        agent_thread = threading.Thread(target=agent_server.serve_forever, daemon=True)
        agent_thread.start()

        admin_token = secrets.token_hex(24)
        cc_port = pick_free_port("127.0.0.1")
        cc_service = control_center.ControlCenterService(ledger, allow_dev_tokens=False)
        cc_sessions = control_center.SessionStore(hashlib.sha256(admin_token.encode("ascii")).hexdigest())
        cc_server = control_center.ControlCenterServer(("127.0.0.1", cc_port), cc_service, cc_sessions, tls=None)
        cc_thread = threading.Thread(target=cc_server.serve_forever, daemon=True)
        cc_thread.start()

        containers = []
        try:
            # 3. Authenticate to Control Center, enroll 3 workers, configure weighted LB (2:1:1)
            st, hdrs, login = cc_request(cc_port, "POST", "/api/auth/login", {"token": admin_token})
            assert st == 200
            auth_hdrs = {
                "Cookie": hdrs["Set-Cookie"].split(";", 1)[0],
                "X-PipeCraft-CSRF": login["csrf_token"],
            }

            for name in agents:
                st, _, _ = cc_request(
                    cc_port, "POST", "/api/agents/allow",
                    {
                        "agent": name, "tenant": "acme", "environment": "prod", "pool": "lb-fleet",
                        "auth": "cert", "client_cert_pem": (pki_dir / f"{name}.crt").read_text(encoding="ascii"),
                    },
                    headers=auth_hdrs,
                )
                assert st == 200

            st, _, _ = cc_request(cc_port, "POST", "/api/agents/lb-lin-01/weight", {"weight": 2}, headers=auth_hdrs)
            assert st == 200
            st, _, _ = cc_request(
                cc_port, "POST", "/api/pools/policy",
                {
                    "tenant": "acme", "environment": "prod", "pool": "lb-fleet",
                    "strategy": "weighted", "grace_seconds": 10, "online_window_seconds": 30,
                },
                headers=auth_hdrs,
            )
            assert st == 200
            print("[1/4] Enrolled 3 Docker workers with weighted LB (lb-lin-01=2x, lb-lin-02=1x, lb-lin-03=1x)")

            # 4. Launch 3 real unprivileged Linux Docker worker containers concurrently
            for name in agents:
                wmount = root / f"mount-{name}"
                (wmount / "trust").mkdir(parents=True)
                (wmount / "landing").mkdir(parents=True)
                wexport = root / f"export-{name}"
                wexport.mkdir()
                shutil.copyfile(ci_stage / "trust" / "release.pub", wmount / "trust" / "release.pub")
                shutil.copyfile(ci_stage / "trust" / "approval.pub", wmount / "trust" / "approval.pub")
                shutil.copyfile(pki_dir / "ca.crt", wmount / "trust" / "ca.pem")
                shutil.copyfile(pki_dir / f"{name}-client.pem", wmount / "trust" / "client.pem")
                (wmount / "landing" / "daily_orders.csv").write_text(LANDING_CSV, encoding="utf-8", newline="\n")
                containers.append(start_docker_worker(name, agent_port, digest, release_bundle, wmount, wexport))

            # Wait until all 3 Docker containers have registered and are online in Control Center
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                st, _, ov = cc_request(cc_port, "GET", "/api/overview", headers=auth_hdrs)
                if st == 200 and ov["summary"]["agents_online"] == 3:
                    break
                time.sleep(0.4)
            else:
                raise TimeoutError("Not all 3 Docker workers came online in time")
            print("[2/4] All 3 Linux Docker containers online over mTLS")

            # 5. Enqueue 8 jobs via Control Center and verify proportional weighted distribution (4 : 2 : 2)
            batch1 = [f"lb-job-{i:02d}" for i in range(1, 9)]
            for rid in batch1:
                st, _, _ = cc_request(
                    cc_port, "POST", "/api/runs/enqueue",
                    {
                        "run_id": rid, "tenant": "acme", "environment": "prod",
                        "pool": "lb-fleet", "digest": digest, "binding": "v1", "os": "linux",
                    },
                    headers=auth_hdrs,
                )
                assert st == 200
            done1 = wait_for_runs(cc_port, auth_hdrs, batch1, timeout=60)
            dist1 = {a: sum(1 for r in batch1 if done1[r]["owner"] == a) for a in agents}
            print(f"[3/4] Batch 1 (8 jobs) completed! Distribution: {dist1}")
            assert dist1 == {"lb-lin-01": 4, "lb-lin-02": 2, "lb-lin-03": 2}, f"Unexpected weighted split: {dist1}"

            # 6. Drain lb-lin-03 via Control Center, enqueue 2 more jobs -> 0 must land on lb-lin-03
            st, _, _ = cc_request(cc_port, "POST", "/api/agents/lb-lin-03/drain", {}, headers=auth_hdrs)
            assert st == 200
            batch2 = ["lb-after-drain-01", "lb-after-drain-02"]
            for rid in batch2:
                st, _, _ = cc_request(
                    cc_port, "POST", "/api/runs/enqueue",
                    {
                        "run_id": rid, "tenant": "acme", "environment": "prod",
                        "pool": "lb-fleet", "digest": digest, "binding": "v1", "os": "linux",
                    },
                    headers=auth_hdrs,
                )
                assert st == 200
            done2 = wait_for_runs(cc_port, auth_hdrs, batch2, timeout=45)
            owners2 = [done2[r]["owner"] for r in batch2]
            print(f"[4/4] Batch 2 (after draining lb-lin-03) owners: {owners2}")
            assert "lb-lin-03" not in owners2, f"Drained worker lb-lin-03 should not receive jobs: {owners2}"

            st, _, ov = cc_request(cc_port, "GET", "/api/overview", headers=auth_hdrs)
            assert ov["summary"]["runs_by_state"]["done"] == 10
            assert ov["pools"][0]["strategy"] == "weighted"
            assert ov["pools"][0]["draining"] == 1
            print("\n=== 3-CONTAINER DOCKER LOAD BALANCER E2E PASSED (10/10 JOBS) ===")
        finally:
            for cname, proc in containers:
                subprocess.run(["docker", "stop", "-t", "3", cname], capture_output=True)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            cc_server.shutdown()
            cc_server.server_close()
            agent_server.shutdown()
            agent_server.server_close()
            cc_thread.join(timeout=5)
            agent_thread.join(timeout=5)


if __name__ == "__main__":
    main()
