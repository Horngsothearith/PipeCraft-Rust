"""Exercise the local or --enterprise Compose stack in a disposable project."""
import argparse
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time


def main(root, enterprise=False):
    project = "pipecraft-check-" + secrets.token_hex(6)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    manifest = "compose.enterprise.yaml" if enterprise else "compose.yaml"
    port_var = "PIPECRAFT_ENTERPRISE_PORT" if enterprise else "PIPECRAFT_CONSOLE_PORT"

    def compose(*args):
        return subprocess.check_output(
            ["docker", "compose", "-p", project, "-f", manifest, *args],
            cwd=root, env={**os.environ, port_var: str(port)}, timeout=600,
        )

    def read(service, path):
        return compose("exec", "-T", service, "cat", path)

    def api(path, body=None, expected=200):
        client = HTTPSConnection("127.0.0.1", port, timeout=5, context=tls)
        try:
            client.request("GET" if body is None else "POST", "/api/" + path,
                           body=json.dumps(body).encode() if body is not None else None, headers=headers)
            reply = client.getresponse()
            data = json.load(reply)
            assert reply.status == expected, (path, reply.status)
            if path == "auth/login":
                cookie = reply.getheader("Set-Cookie")
                assert "Secure" in cookie and "HttpOnly" in cookie
                headers.update({"Cookie": cookie.split(";")[0], "X-PipeCraft-CSRF": data["csrf_token"]})
            return data
        finally:
            client.close()

    def verify(run_id):
        deadline = time.monotonic() + 25
        while True:
            detail = api("runs/" + run_id)
            if detail["run"]["state"] == "done":
                break
            if detail["run"]["state"] == "failed" or time.monotonic() > deadline:
                raise RuntimeError(detail)
            time.sleep(0.25)
        assert [row["action"] for row in detail["events"]] == ["done", "committing", "claimed", "enqueued"]
        receipt = read("agent", f"/state/journal/{run_id}.receipt.json")
        record = json.loads(receipt)
        assert record["phase"] == "published" and record["volume"] == volume
        assert record["counts"] == {"rows": 9, "rejected": 3}
        csv = read("agent", f"/state/output/{run_id}/paid-orders.csv")
        assert csv == (root / "crates/pipecraft-agent/fixtures/orders/expected.csv").read_bytes()
        assert hashlib.sha256(csv).hexdigest() == record["output_sha256"]
        return receipt

    def private_checks():
        services = json.loads(compose("config", "--format", "json"))["services"]
        assert {name for name, svc in services.items() if svc.get("ports")} == {"console"}
        assert set(services["agent"]["networks"]) == {"requests", "private-net"}
        assert set(services["ledger"]["networks"]) == {"ledger-net"}
        assert set(services["registry"]["networks"]) == {"private-net"}
        for service in ("console", "control", "enroll", "seed", "ledger"):
            mounts = {mount["source"] for mount in services[service]["volumes"]}
            assert mounts <= {"console-data", "control-data", "pg-init", "ledger-data"}, mounts
            assert "private-net" not in services[service]["networks"]
        assert services["sign"]["network_mode"] == "none"
        assert {v["source"] for v in services["approve"]["volumes"]} == {"approver-data", "approved"}
        assert {v["source"] for v in services["agent"]["volumes"]} == {"agent-data"}
        registry = ["exec", "-T", "registry", "python", "-B", "private_registry.py", "--root", "/registry"]
        history = json.loads(compose(*registry, "events"))
        assert [(e["role"], e["action"]) for e in reversed(history) if e["digest"]] == [
            ("ci", "release_published"), ("approver", "file_fetched"), ("approver", "file_fetched"),
            ("approver", "digest_approved"), *[("agent", "file_fetched")] * 3,
        ]
        release, = api("releases")["releases"]
        assert set(release) == {"release_id", "tenant", "environment", "pool", "runtime", "digest",
                                "binding", "issued", "expires", "registered_at", "enabled"}
        assert release["release_id"] == "orders-v1" and release["runtime"] == "csv-v1"
        digest = release["digest"]
        assert digest == hashlib.sha256((root / "crates/pipecraft-agent/fixtures/orders/project.flow.json").read_bytes()).hexdigest()
        assert api("overview")["private_registry"]
        assert api("studio/config")["private_registry"]
        assert api("logs?store=local")["backend"] == "postgresql"
        api("artifacts", {"project_flow_json": "private-test-sentinel"}, expected=404)
        api(f"artifacts/{digest}/project.flow.json", expected=404)
        api("studio/config", {"config": {"contexts": {"private": "private-test-sentinel"}}}, expected=403)
        api("runs/enqueue", {"run_id": "unknown", "digest": "a" * 64}, expected=409)
        api("runs/enqueue", {"run_id": "wrongpool", "digest": digest, "pool": "other"}, expected=409)
        api("runs/enqueue", {"run_id": "wrongruntime", "digest": digest, "runtime": "db-v1"}, expected=409)
        return digest

    def scheduled_run(digest):
        # Use the ledger's clock for the first occurrence. Repeating the request
        # and restarting the services must preserve this run and its receipt.
        spec = {"schedule_id": "daily-orders", "digest": digest, "every_seconds": 86400}
        schedule = api("schedules", spec)
        assert api("schedules", spec)["first_due"] == schedule["first_due"]
        deadline = time.monotonic() + 25
        while True:
            matches = [r for r in api("runs")["runs"] if r["schedule_id"] == spec["schedule_id"]]
            if matches:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("scheduled occurrence was never dispatched")
            time.sleep(0.25)
        run, = matches
        assert run["digest"] == digest and run["due"] == schedule["first_due"]
        return run["run_id"], verify(run["run_id"])

    def check_private_failure():
        # A previously verified cache must not substitute for private registry
        # authorization on a fresh attempt. Never send a driver traceback upstream.
        compose("exec", "-T", "registry", "python", "-B", "private_registry.py", "--root", "/registry",
                "revoke", "--name", "docker-01")
        api("runs/enqueue", {"job_id": "orders", "run_id": "blocked"})
        deadline = time.monotonic() + 25
        while True:
            record = api("runs/blocked")["run"]
            if record["state"] == "failed":
                break
            if time.monotonic() >= deadline or record["state"] == "done":
                raise RuntimeError("the revoked worker did not fail closed")
            time.sleep(0.25)
        assert record["code"] == "invalid_release" and not record.get("error_message")
        compose("exec", "-T", "agent", "test", "!", "-e", "/state/output/blocked/paid-orders.csv")
        # Inspect all ledger columns and logs without printing any contents.
        dump = compose("exec", "-T", "ledger", "pg_dump", "-U", "postgres", "--data-only", "pipecraft")
        for sentinel in (b"private-test-sentinel", b"paidStatus=Paid", b"Payment check",
                         b"paid-orders.csv", b"UnitPrice = round", b"BEGIN PRIVATE KEY", token.encode()):
            assert sentinel not in dump, "unexpected private data in ledger"

    try:
        compose("up", "-d", "--build", "--wait", "--wait-timeout", "60")
        tls = ssl.create_default_context(cadata=read("console", "/control/ca.pem").decode())
        token = read("console", "/control/operator.token").decode().strip()
        headers = {"Content-Type": "application/json"}
        assert api("auth/login", {"token": token})["authenticated"]
        volume = read("agent", "/state/volume.id").decode()
        original = verify("first-run")
        if enterprise:
            scheduled_id, scheduled_receipt = scheduled_run(private_checks())
        worker, = api("agents")["agents"]
        assert worker["online"] and worker["auth"] == "cert" and worker["agent"] == "docker-01"
        assert worker["volume"] == volume and worker["os"] == "linux"
        assert token.encode() not in compose("logs", "--no-color")
        compose("down")
        compose("up", "-d", "--wait", "--wait-timeout", "60")
        assert api("auth/login", {"token": token})["authenticated"]
        assert read("agent", "/state/volume.id").decode() == volume
        assert verify("first-run") == original
        if enterprise:
            assert verify(scheduled_id) == scheduled_receipt
            assert not api("schedules/daily-orders/pause", {})["enabled"]
        assert len(api("runs")["runs"]) == (2 if enterprise else 1)
        api("runs/enqueue", {"job_id": "orders", "run_id": "second-run"})
        verify("second-run")
        if enterprise:
            check_private_failure()
        assert not api("auth/logout", {})["authenticated"]
        assert not api("auth/session")["authenticated"]
        print(f"{manifest} passed. Verified mTLS, console, signed CSV, restart, receipt and redispatch.")
    except Exception:
        sys.stderr.buffer.write(compose("logs", "--tail", "20"))
        raise
    finally:
        compose("down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", nargs="?", type=Path, default=Path(__file__).resolve().parents[2])
    cli.add_argument("--enterprise", action="store_true")
    args = cli.parse_args()
    main(args.root.resolve(), args.enterprise)
