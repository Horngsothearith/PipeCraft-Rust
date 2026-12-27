"""Exercise the local Compose stack in a disposable project, from source or an extracted ZIP."""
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


def main(root):
    project = "pipecraft-check-" + secrets.token_hex(6)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    def compose(*args):
        return subprocess.check_output(
            ["docker", "compose", "-p", project, "-f", "compose.yaml", *args],
            cwd=root, env={**os.environ, "PIPECRAFT_CONSOLE_PORT": str(port)}, timeout=600,
        )

    def read(service, path):
        return compose("exec", "-T", service, "cat", path)

    def api(path, body=None):
        client = HTTPSConnection("127.0.0.1", port, timeout=5, context=tls)
        try:
            client.request("GET" if body is None else "POST", "/api/" + path,
                           body=json.dumps(body).encode() if body is not None else None, headers=headers)
            reply = client.getresponse()
            data = json.load(reply)
            assert reply.status == 200, (path, reply.status)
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

    try:
        compose("up", "-d", "--build", "--wait", "--wait-timeout", "60")
        tls = ssl.create_default_context(cadata=read("console", "/control/ca.pem").decode())
        token = read("console", "/control/operator.token").decode().strip()
        headers = {"Content-Type": "application/json"}
        assert api("auth/login", {"token": token})["authenticated"]
        volume = read("agent", "/state/volume.id").decode()
        original = verify("first-run")
        worker, = api("agents")["agents"]
        assert worker["online"] and worker["auth"] == "cert" and worker["agent"] == "docker-01"
        assert worker["volume"] == volume and worker["os"] == "linux"
        assert token.encode() not in compose("logs", "--no-color")
        compose("down")
        compose("up", "-d", "--wait", "--wait-timeout", "60")
        assert api("auth/login", {"token": token})["authenticated"]
        assert read("agent", "/state/volume.id").decode() == volume
        assert verify("first-run") == original
        assert len(api("runs")["runs"]) == 1
        api("runs/enqueue", {"job_id": "orders", "run_id": "second-run"})
        verify("second-run")
        assert not api("auth/logout", {})["authenticated"]
        assert not api("auth/session")["authenticated"]
        print("Compose passed: mTLS, console, signed CSV, durable receipt and second dispatch.")
    except Exception:
        sys.stderr.buffer.write(compose("logs", "--tail", "20"))
        raise
    finally:
        compose("down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2])
