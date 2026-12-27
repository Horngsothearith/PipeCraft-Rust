#!/usr/bin/env python3
"""End-to-end enterprise pipeline test:

1. Design a PipeCraft Studio v2 CSV job in a Studio Workspace and push to a bare Git remote ("GitHub").
2. CI clone from Git, validate, dual-sign (release + approval Ed25519 keys) -> immutable digest.
3. Generate private mTLS PKI (CA + server cert + Docker worker client cert) and start:
   - control.py serve (mTLS HTTPS agent polling plane)
   - control_center.py serve (operator web console sharing the same SQLite ledger)
4. Enroll the Linux Docker worker (mTLS PEM cert) and enqueue the job via Control Center HTTP API.
5. Run the real Linux x86-64 pipecraft-agent + Landlock/seccomp pipecraft-runner inside Docker,
   polling outbound over mTLS to host.docker.internal, executing the job, and publishing the CSV.
6. Verify Control Center API state, audit trail, and byte-for-byte CSV output from Docker.
"""

from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import control
import control_center


REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_ROOT = REPO_ROOT.parent / "PipeCraft-Agent-Release"
WIN_AGENT = RELEASE_ROOT / "windows-x64" / "bin" / "pipecraft-agent.exe"
LINUX_BIN_DIR = RELEASE_ROOT / "linux-x86_64" / "bin"
OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
GIT = shutil.which("git") or r"C:\Program Files\Git\cmd\git.exe"

STUDIO_PROJECT = {
    "version": 2,
    "name": "Order Settlement E2E",
    "steps": [
        {
            "component": "read",
            "values": ["daily_orders.csv"],
            "key": "11111111111111111111111111111111",
            "x": 80,
            "y": 140,
            "label": "Daily Orders CSV",
        },
        {
            "component": "filter",
            "values": ["Status", "Equals", "${paidStatus}"],
            "key": "22222222222222222222222222222222",
            "x": 340,
            "y": 140,
            "label": "Paid Filter",
        },
        {
            "component": "map",
            "values": [
                "Order = [Order]\nRegion = upper([Region])\nNetAmount = round([Amount] - [Discount], 2)"
            ],
            "key": "33333333333333333333333333333333",
            "x": 600,
            "y": 100,
            "label": "Calculate Net Amount",
        },
        {
            "component": "write",
            "values": ["settled-orders", "CSV"],
            "key": "44444444444444444444444444444444",
            "x": 860,
            "y": 100,
            "label": "Settled Orders Output",
        },
        {
            "component": "log",
            "values": [],
            "key": "55555555555555555555555555555555",
            "x": 600,
            "y": 240,
            "label": "Rejected Orders",
        },
    ],
    "links": [
        {
            "from": "11111111111111111111111111111111",
            "to": "22222222222222222222222222222222",
            "port": 0,
            "reject": False,
            "name": "raw_orders",
        },
        {
            "from": "22222222222222222222222222222222",
            "to": "33333333333333333333333333333333",
            "port": 0,
            "reject": False,
            "name": "paid",
        },
        {
            "from": "33333333333333333333333333333333",
            "to": "44444444444444444444444444444444",
            "port": 0,
            "reject": False,
            "name": "settled",
        },
        {
            "from": "22222222222222222222222222222222",
            "to": "55555555555555555555555555555555",
            "port": 0,
            "reject": True,
            "name": "rejected",
        },
    ],
    "context": "paidStatus=Paid",
}

LANDING_CSV = (
    "Order,Region,Status,Amount,Discount\n"
    "ORD-1001,apac,Paid,120.50,10.50\n"
    "ORD-1002,emea,Pending,85.00,0.00\n"
    "ORD-1003,na,Paid,250.00,25.25\n"
    "ORD-1004,latam,Cancelled,40.00,5.00\n"
    "ORD-1005,apac,Paid,99.99,0.00\n"
    "ORD-1006,emea,Paid,500.00,49.95\n"
)

EXPECTED_CSV = (
    "Order,Region,NetAmount\n"
    "ORD-1001,APAC,110\n"
    "ORD-1003,NA,224.75\n"
    "ORD-1005,APAC,99.99\n"
    "ORD-1006,EMEA,450.05\n"
)


def run(args, *, cwd=None):
    res = subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {args}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def pick_free_port(host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def cc_request(port, method, path, body=None, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def generate_mtls_pki(pki_dir: Path):
    """Generate a private CA, server cert (with host.docker.internal SAN), and client cert."""
    pki_dir.mkdir(parents=True, exist_ok=True)

    # CA
    run([
        OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(pki_dir / "ca.key"),
        "-out", str(pki_dir / "ca.crt"),
        "-days", "2", "-subj", "/CN=PipeCraft Pilot CA",
    ])

    # Server cert (SAN covers host.docker.internal and 127.0.0.1)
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

    # Docker Linux agent client cert
    cli_ext = pki_dir / "client.ext"
    cli_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\n",
        encoding="ascii",
    )
    run([
        OPENSSL, "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(pki_dir / "docker-lin01.key"),
        "-out", str(pki_dir / "docker-lin01.csr"),
        "-subj", "/CN=docker-lin01",
    ])
    run([
        OPENSSL, "x509", "-req",
        "-in", str(pki_dir / "docker-lin01.csr"),
        "-CA", str(pki_dir / "ca.crt"),
        "-CAkey", str(pki_dir / "ca.key"),
        "-CAcreateserial",
        "-out", str(pki_dir / "docker-lin01.crt"),
        "-days", "2",
        "-extfile", str(cli_ext),
    ])
    # Agent expects combined cert + key in trust/client.pem
    (pki_dir / "docker-lin01-client.pem").write_text(
        (pki_dir / "docker-lin01.crt").read_text(encoding="ascii")
        + (pki_dir / "docker-lin01.key").read_text(encoding="ascii"),
        encoding="ascii",
        newline="\n",
    )


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    assert WIN_AGENT.is_file(), f"Missing Windows agent binary: {WIN_AGENT}"
    assert (LINUX_BIN_DIR / "pipecraft-agent").is_file(), f"Missing Linux agent binary: {LINUX_BIN_DIR}"
    assert (LINUX_BIN_DIR / "pipecraft-runner").is_file(), f"Missing Linux runner binary: {LINUX_BIN_DIR}"
    assert Path(OPENSSL).is_file(), f"Missing openssl: {OPENSSL}"

    with tempfile.TemporaryDirectory(prefix="pipecraft-e2e-docker-") as tmp_str:
        root = Path(tmp_str)
        print(f"E2E scratch directory: {root}")

        # ------------------------------------------------------------------
        # STAGE 1: Design in PipeCraft Studio Workspace & Push to Git Remote
        # ------------------------------------------------------------------
        print("\n[Stage 1] Designing job in PipeCraft Studio Workspace & pushing to Git remote...")
        bare_remote = root / "github-origin.git"
        run([GIT, "init", "--bare", "--initial-branch=main", str(bare_remote)])

        studio_ws = root / "StudioWorkspace"
        (studio_ws / "Projects").mkdir(parents=True)
        (studio_ws / "Input").mkdir(parents=True)
        (studio_ws / "Output").mkdir(parents=True)
        (studio_ws / ".gitignore").write_text(
            "# PipeCraft Studio workspace ignores\n.session\n*.tmp\nInput/\nOutput/\nConnections/\n",
            encoding="utf-8",
            newline="\n",
        )
        project_file = studio_ws / "Projects" / "order_settlement.flow.json"
        project_file.write_text(json.dumps(STUDIO_PROJECT, indent=2) + "\n", encoding="utf-8", newline="\n")
        # Local designer sample CSV (must NOT be committed/pushed to Git)
        (studio_ws / "Input" / "daily_orders.csv").write_text(LANDING_CSV, encoding="utf-8", newline="\n")

        run([GIT, "init", "--initial-branch=main"], cwd=studio_ws)
        run([GIT, "config", "user.name", "PipeCraft Designer"], cwd=studio_ws)
        run([GIT, "config", "user.email", "designer@acme.example"], cwd=studio_ws)
        run([GIT, "add", ".gitignore", "Projects/order_settlement.flow.json"], cwd=studio_ws)
        run([GIT, "commit", "-m", "feat: add order_settlement v2 pipeline"], cwd=studio_ws)
        commit_sha = run([GIT, "rev-parse", "HEAD"], cwd=studio_ws)
        run([GIT, "remote", "add", "origin", str(bare_remote)], cwd=studio_ws)
        run([GIT, "push", "-u", "origin", "main"], cwd=studio_ws)

        tracked = run([GIT, "ls-tree", "-r", "--name-only", "HEAD"], cwd=bare_remote).splitlines()
        assert tracked == [".gitignore", "Projects/order_settlement.flow.json"], f"Unexpected tracked files: {tracked}"
        print(f"  OK: Pushed commit {commit_sha[:10]} to {bare_remote.name}; tracked={tracked} (zero raw data in Git)")

        # ------------------------------------------------------------------
        # STAGE 2: CI Clone, Validate & Dual-Sign Release (Release + Approval)
        # ------------------------------------------------------------------
        print("\n[Stage 2] CI checkout from Git remote & dual-signing immutable release...")
        ci_checkout = root / "ci-checkout"
        run([GIT, "clone", "--branch", "main", "--single-branch", str(bare_remote), str(ci_checkout)])
        cloned_project = ci_checkout / "Projects" / "order_settlement.flow.json"
        assert cloned_project.is_file()
        assert not (ci_checkout / "Input").exists(), "Raw Input/ must never appear in Git clone"

        ci_keys = root / "ci-keys"
        ci_keys.mkdir()
        ci_stage = root / "ci-stage"
        run([
            str(WIN_AGENT), "init", "--root", str(ci_stage), "--agent", "ci-builder",
            "--tenant", "acme", "--environment", "prod", "--pool", "docker-linux", "--binding", "v1",
        ])
        ci_cfg = ci_stage / "agent.json"
        run([str(WIN_AGENT), "keygen", "--private", str(ci_keys / "release.key"), "--public", str(ci_stage / "trust" / "release.pub")])
        run([str(WIN_AGENT), "keygen", "--private", str(ci_keys / "approval.key"), "--public", str(ci_stage / "trust" / "approval.pub")])

        packed = json.loads(run([
            str(WIN_AGENT), "pack", "--config", str(ci_cfg),
            "--project", str(cloned_project),
            "--key", str(ci_keys / "release.key"),
        ]))
        digest = packed["digest"]
        run([
            str(WIN_AGENT), "approve", "--config", str(ci_cfg),
            "--digest", digest, "--key", str(ci_keys / "approval.key"), "--ttl-seconds", "3600",
        ])
        checked = json.loads(run([str(WIN_AGENT), "check", "--config", str(ci_cfg), "--digest", digest]))
        assert checked == {"digest": digest, "approved": True}
        release_bundle = ci_stage / "registry" / digest
        print(f"  OK: Dual-signed release digest={digest[:16]}... verified (release.pub + approval.pub)")

        # ------------------------------------------------------------------
        # STAGE 3: Generate Private mTLS PKI & Launch Control Plane + Control Center
        # ------------------------------------------------------------------
        print("\n[Stage 3] Provisioning mTLS PKI and launching Control Plane + Control Center...")
        pki_dir = root / "pki"
        generate_mtls_pki(pki_dir)

        db_path = root / "control.db"
        control_center.ensure_db_initialized(db_path)
        ledger = control.Ledger(db_path, lease=60, attempts=3)

        # Agent mTLS server bound to 0.0.0.0 so Docker container connects via host.docker.internal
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

        # Control Center web console on loopback (production mode: allow_dev_tokens=False)
        admin_token = secrets.token_hex(24)
        cc_port = pick_free_port("127.0.0.1")
        cc_service = control_center.ControlCenterService(ledger, allow_dev_tokens=False)
        cc_sessions = control_center.SessionStore(hashlib.sha256(admin_token.encode("ascii")).hexdigest())
        cc_server = control_center.ControlCenterServer(("127.0.0.1", cc_port), cc_service, cc_sessions, tls=None)
        cc_thread = threading.Thread(target=cc_server.serve_forever, daemon=True)
        cc_thread.start()
        print(f"  OK: Agent mTLS plane listening on https://0.0.0.0:{agent_port}")
        print(f"  OK: Control Center listening on http://127.0.0.1:{cc_port}")

        try:
            # ------------------------------------------------------------------
            # STAGE 4: Enroll Docker Worker & Enqueue Job via Control Center API
            # ------------------------------------------------------------------
            print("\n[Stage 4] Enrolling Docker Linux worker & deploying job via Control Center API...")
            st, hdrs, login_body = cc_request(cc_port, "POST", "/api/auth/login", {"token": admin_token})
            assert st == 200 and login_body["authenticated"], f"Login failed: {st} {login_body}"
            cookie_pair = hdrs["Set-Cookie"].split(";", 1)[0]
            auth_hdrs = {"Cookie": cookie_pair, "X-PipeCraft-CSRF": login_body["csrf_token"]}

            client_cert_pem = (pki_dir / "docker-lin01.crt").read_text(encoding="ascii")
            st, _, enrolled = cc_request(
                cc_port, "POST", "/api/agents/allow",
                {
                    "agent": "docker-lin01",
                    "tenant": "acme",
                    "environment": "prod",
                    "pool": "docker-linux",
                    "auth": "cert",
                    "client_cert_pem": client_cert_pem,
                },
                headers=auth_hdrs,
            )
            assert st == 200 and enrolled == {"agent": "docker-lin01", "enabled": True}, f"Enroll failed: {st} {enrolled}"

            run_id = "e2e-docker-settlement-01"
            st, _, enqueued = cc_request(
                cc_port, "POST", "/api/runs/enqueue",
                {
                    "run_id": run_id,
                    "tenant": "acme",
                    "environment": "prod",
                    "pool": "docker-linux",
                    "digest": digest,
                    "binding": "v1",
                    "os": "linux",
                },
                headers=auth_hdrs,
            )
            assert st == 200 and enqueued["state"] == "queued", f"Enqueue failed: {st} {enqueued}"
            print(f"  OK: Enrolled docker-lin01 (mTLS leaf pinned) and enqueued {run_id} (state=queued)")

            # ------------------------------------------------------------------
            # STAGE 5: Run Real Linux Agent + Landlock/Seccomp Runner Inside Docker
            # ------------------------------------------------------------------
            print("\n[Stage 5] Running Linux pipecraft-agent inside unprivileged Docker container...")
            docker_inputs = root / "docker-mount"
            (docker_inputs / "trust").mkdir(parents=True)
            (docker_inputs / "landing").mkdir(parents=True)
            docker_export = root / "docker-export"
            docker_export.mkdir()

            # Mount ONLY public keys + worker cert/CA (NEVER release.key / approval.key / ca.key)
            shutil.copyfile(ci_stage / "trust" / "release.pub", docker_inputs / "trust" / "release.pub")
            shutil.copyfile(ci_stage / "trust" / "approval.pub", docker_inputs / "trust" / "approval.pub")
            shutil.copyfile(pki_dir / "ca.crt", docker_inputs / "trust" / "ca.pem")
            shutil.copyfile(pki_dir / "docker-lin01-client.pem", docker_inputs / "trust" / "client.pem")
            (docker_inputs / "landing" / "daily_orders.csv").write_text(LANDING_CSV, encoding="utf-8", newline="\n")

            container_cmd = (
                f"set -eu; umask 077; "
                f"mkdir -p /tmp/bin; "
                f"cp /binaries/pipecraft-agent /binaries/pipecraft-runner /tmp/bin/; "
                f"chmod 755 /tmp/bin/pipecraft-agent /tmp/bin/pipecraft-runner; "
                f"/tmp/bin/pipecraft-agent init --root /tmp/state --agent docker-lin01 "
                f"  --endpoint https://host.docker.internal:{agent_port} "
                f"  --tenant acme --environment prod --pool docker-linux --binding v1; "
                f"cp /inputs/trust/release.pub /inputs/trust/approval.pub /inputs/trust/ca.pem /inputs/trust/client.pem /tmp/state/trust/; "
                f"chmod 600 /tmp/state/trust/*; "
                f"/tmp/bin/pipecraft-agent install-release --config /tmp/state/agent.json --digest {digest} --from /release; "
                f"/tmp/bin/pipecraft-agent stage-input --config /tmp/state/agent.json --input /inputs/landing/daily_orders.csv; "
                f"/tmp/bin/pipecraft-agent serve --config /tmp/state/agent.json --once; "
                f"cp /tmp/state/output/{run_id}/settled-orders.csv /export/settled-orders.csv; "
                f"cp /tmp/state/journal/{run_id}.receipt.json /export/receipt.json"
            )

            docker_out = run([
                "docker", "run", "--rm",
                "--user", "1001:1001",
                "--add-host", "host.docker.internal:host-gateway",
                "--mount", f"type=bind,source={LINUX_BIN_DIR},target=/binaries,readonly",
                "--mount", f"type=bind,source={release_bundle},target=/release,readonly",
                "--mount", f"type=bind,source={docker_inputs},target=/inputs,readonly",
                "--mount", f"type=bind,source={docker_export},target=/export",
                "debian:bookworm-slim",
                "sh", "-ec", container_cmd,
            ])
            print(f"  OK: Docker container completed cleanly:\n      {docker_out.replace(chr(10), chr(10) + '      ')}")

            # ------------------------------------------------------------------
            # STAGE 6: Verify Control Center Dashboard, Audit Trail & CSV Output
            # ------------------------------------------------------------------
            print("\n[Stage 6] Verifying Control Center state, audit trail, and published CSV...")
            st, _, detail = cc_request(cc_port, "GET", f"/api/runs/{run_id}", headers=auth_hdrs)
            assert st == 200
            run_row = detail["run"]
            actions = [e["action"] for e in detail["events"]]
            assert run_row["state"] == "done", f"Expected done, got: {run_row}"
            assert run_row["owner"] == "docker-lin01"
            assert run_row["attempt"] == 1
            assert actions == ["done", "committing", "claimed", "enqueued"], f"Unexpected trail: {actions}"

            st, _, overview = cc_request(cc_port, "GET", "/api/overview", headers=auth_hdrs)
            assert st == 200
            assert overview["summary"]["agents_linux"] == 1
            assert overview["summary"]["runs_by_state"]["done"] == 1
            agent_row = overview["agents"][0]
            assert agent_row["agent"] == "docker-lin01"
            assert agent_row["os"] == "linux"
            assert agent_row["arch"] == "x86_64"
            assert agent_row["auth"] == "cert"
            assert "fingerprint" not in agent_row

            published_bytes = (docker_export / "settled-orders.csv").read_bytes()
            published_csv = published_bytes.decode("utf-8").replace("\r\n", "\n")
            receipt = json.loads((docker_export / "receipt.json").read_text(encoding="utf-8"))
            assert published_csv == EXPECTED_CSV, f"CSV mismatch!\nGot:\n{published_csv}\nExpected:\n{EXPECTED_CSV}"
            assert receipt["counts"] == {"rows": 4, "rejected": 2}, f"Unexpected receipt: {receipt}"
            assert receipt["phase"] == "published"
            assert receipt["output_sha256"] == hashlib.sha256(published_bytes).hexdigest()

            print("  OK: Control Center overview & run state verified (state=done, owner=docker-lin01, os=linux, auth=cert)")
            print(f"  OK: Audit trail verified: {' -> '.join(reversed(actions))}")
            print(f"  OK: Receipt verified: phase={receipt['phase']}, rows={receipt['counts']['rows']}, rejected={receipt['counts']['rejected']}, output_sha256={receipt['output_sha256'][:16]}...")
            print("  OK: Published CSV matches expected output byte-for-byte:")
            for line in published_csv.strip().splitlines():
                print(f"      {line}")
            print("\n=== FULL END-TO-END PIPELINE PASSED ===")
        finally:
            cc_server.shutdown()
            cc_server.server_close()
            agent_server.shutdown()
            agent_server.server_close()
            cc_thread.join(timeout=5)
            agent_thread.join(timeout=5)


if __name__ == "__main__":
    main()
