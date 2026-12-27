"""Disposable production qualification. Never mounts site files or calls a site endpoint."""
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PG = "postgres:16-alpine@sha256:20edbde7749f822887a1a022ad526fde0a47d6b2be9a8364433605cf65099416"
# Only the test fixture container has the disposable CA and sample signer.
PROVISION = """
from enterprise_private import *
os.umask(0o077)
provision()
pg = Path('/pg-init')
ca = Path('/control/ca.pem')
certificate('ledger', pg / 'db.crt', pg / 'db.key', '-CA', ca, '-CAkey', '/tmp/ca.key',
            '-addext', 'subjectAltName=DNS:ledger,DNS:standby',
            '-addext', 'extendedKeyUsage=serverAuth')
shutil.copyfile(ca, pg / 'db-ca.crt')
for root in (Path('/control'), Path('/console')):
    p = root / 'ledger.dsn'
    p.write_text(p.read_text().replace('host=ledger ', 'host=ledger,standby ')
                 .replace('sslmode=disable','sslmode=verify-full sslrootcert=/control/ca.pem'))
Path('/console/operator.token').unlink()
replica = secrets.token_hex(32)
(pg / '02-replication.sql').write_text(f"CREATE ROLE replicator LOGIN REPLICATION PASSWORD '{replica}';")
(pg / 'replica.pass').write_text(replica)
for p in pg.iterdir():
    p.chmod(0o444)
"""
# These two databases and the replication account exist only inside a disposable
# network. All application connections must negotiate verified TLS.
PRIMARY = """
install -o postgres -m 600 /docker-entrypoint-initdb.d/db.key /tmp/db.key
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/docker-entrypoint-initdb.d/db.crt \
-c ssl_key_file=/tmp/db.key
"""
STANDBY = """
install -o postgres -m 600 /fixture/db.key /tmp/db.key
install -d -o postgres -m 700 "$$PGDATA"
export PGPASSWORD="$$(cat /fixture/replica.pass)"
su-exec postgres pg_basebackup -D "$$PGDATA" -R -X stream -d \
'host=ledger user=replicator sslmode=verify-full sslrootcert=/fixture/db-ca.crt application_name=secondary'
exec su-exec postgres postgres -D "$$PGDATA" -c ssl=on -c ssl_cert_file=/fixture/db.crt -c ssl_key_file=/tmp/db.key
"""
PROBE = """
import json, ssl, sys, urllib.request
tls = ssl.create_default_context(cafile='/state/trust/ca.pem')
tls.load_cert_chain('/state/trust/client.pem')
path = sys.argv[1]
body = {} if path.endswith('/claim') else {'attempt': 1}
req = urllib.request.Request('https://control' + path, json.dumps(body).encode(),
             {'Content-Type':'application/json','X-PipeCraft-Agent':'docker-01'})
with urllib.request.urlopen(req,context=tls,timeout=12) as reply:
    print(reply.read().decode() or 'null')
"""


def wait_for(check, description, seconds=55):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.75)
    raise RuntimeError("timed out waiting for " + description)


def overlay(pilot):
    # Import the disposable private roles, never the pilot controller or seed.
    services = {name: pilot["services"][name] for name in
                ("provision", "sign", "publish", "approve", "register", "registry", "agent", "ledger")}
    for service in services.values():
        service.pop("depends_on", None)
    services["registry"]["environment"] = {"PIPECRAFT_PRODUCTION": "1"}
    services["ledger"].update(image=PG, entrypoint=["sh", "-ec", PRIMARY], restart="no")
    services["standby"] = dict(image=PG, entrypoint=["sh", "-ec", STANDBY],
                               networks=["ledger-net"], volumes=["pg-init:/fixture:ro"])
    services["probe"] = dict(image="python:3.12-slim@sha256:804ddf3251a60bbf9c92e73b7566c40428d54d0e79d3428194edf40da6521286", networks=["requests"],
                             volumes=["agent-data:/state:ro"], entrypoint=["python", "-B", "-c", PROBE])
    return dict(services=services, networks={"private-net": {"internal": True}, "ledger-net": {"internal": True}},
                volumes={k: {} for k in pilot["volumes"]})


def qualify(tmp):
    if not __debug__:
        raise RuntimeError("Run without Python optimization so assertions are enabled")
    project = "pc-qualify-" + secrets.token_hex(6)
    with socket.socket() as s1, socket.socket() as s2:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        port = s1.getsockname()[1]
        api_port = s2.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PIPECRAFT_", "COMPOSE_"))}
    env.update(PIPECRAFT_AUTHORITY_ID=secrets.token_hex(16), PIPECRAFT_CONTROL_DIR="control-data",
               PIPECRAFT_CONSOLE_DIR="console-data", PIPECRAFT_PRODUCTION_CONSOLE_PORT=str(port),
               PIPECRAFT_API_PORT=str(api_port), COMPOSE_DISABLE_ENV_FILE="1")
    base = ["docker", "compose", "--project-name", project]
    fixture = Path(tmp) / "fixture.json"
    pilot = json.loads(subprocess.check_output([*base, "-f", "compose.enterprise.yaml", "config",
                                                "--format", "json"], cwd=ROOT, env=env))
    fixture.write_text(json.dumps(overlay(pilot)), encoding="utf-8")

    def compose(*args, data=None, fail=False, quiet=False):
        result = subprocess.run([*base, "-f", "compose.production.yaml", "-f", fixture, *args],
                                input=data, cwd=ROOT, env=env, timeout=750, capture_output=True)
        if (result.returncode == 0) == fail:
            if quiet:
                return b""
            # No service logs, SQL bodies, passwords, config or keys in diagnostics.
            if not fail and args[0] in ("build", "up", "config"):
                print(result.stderr[-1800:].decode(errors="replace"), flush=True)
            raise RuntimeError("unexpected exit for " + " ".join(args[:3]))
        return result.stdout

    def up(*services):
        compose("up", "-d", "--wait", "--wait-timeout", "70", *services)

    def sql(host, statement):
        return compose("exec", "-T", "-u", "postgres", host, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                       "-d", "pipecraft", data=statement.encode(), quiet=True).strip()

    def admin(*args, **kw):
        return compose("run", "--rm", "--no-deps", "-T", "control-a", "python", "-B",
                       "control.py", "--db", "@/control/ledger.dsn", *args, **kw)

    def api(path, body=None, status=200):
        client = HTTPSConnection("127.0.0.1", port, timeout=15, context=tls)
        try:
            client.request("GET" if body is None else "POST", "/api/" + path,
                           None if body is None else json.dumps(body).encode(), headers=headers)
            response = client.getresponse()
            payload = json.load(response)
            assert response.status == status, (path, response.status)
            assert response.getheader("Strict-Transport-Security")
            if path == "auth/login" and status == 200:
                headers.update({"Cookie": response.getheader("Set-Cookie").split(";")[0],
                                "X-PipeCraft-CSRF": payload["csrf_token"]})
            return payload
        finally:
            client.close()

    def probe(path):
        return json.loads(compose("run", "--rm", "--no-deps", "-T", "probe", path))

    try:
        spec = json.loads(compose("config", "--format", "json"))["services"]
        assert {n for n, v in spec.items() if v.get("ports")} == {"console", "control"}
        for name in ("control-a", "control-b", "console"):
            assert spec[name]["environment"]["PIPECRAFT_PRODUCTION"] == "1"
            assert len(spec[name]["volumes"]) == 1 and spec[name]["volumes"][0]["read_only"]
            assert "private-net" not in spec[name]["networks"]
        print("Building the isolated qualification project", flush=True)
        compose("build")
        compose("run", "--rm", "-T", "--entrypoint", "python", "provision", "-B", "-c", PROVISION)
        up("ledger", "registry")
        assert sql("ledger", "SHOW ssl") == b"on"
        assert sql("ledger", "SELECT 'ready' FROM pg_roles WHERE rolname='replicator'") == b"ready"
        compose("exec", "-T", "-u", "postgres", "ledger", "sh", "-ec",
                """echo 'hostssl replication replicator all scram-sha-256' >> "$PGDATA/pg_hba.conf"
                   pg_ctl reload""")
        up("standby")
        wait_for(lambda: sql("ledger", "SELECT state FROM pg_stat_replication") == b"streaming",
                 "streaming replication")
        sql("ledger", "ALTER SYSTEM SET synchronous_standby_names = 'secondary';")
        sql("ledger", "SELECT pg_reload_conf()")
        wait_for(lambda: sql("ledger", "SELECT sync_state FROM pg_stat_replication") == b"sync",
                 "synchronous replication")
        assert sql("ledger", "SELECT ssl FROM pg_stat_ssl JOIN pg_stat_replication USING(pid)") == b"t"
        print("Synchronous TLS replica connected", flush=True)
        assert json.loads(admin("init-ledger"))["production"]
        assert not json.loads(admin("hold-dispatch"))["ready"]
        admin("ready", fail=True)
        assert json.loads(admin("resume-dispatch", "--reconciled"))["ready"]
        admin("allow-ci", "--runtime", "csv-v1", "--client-cert", "/control/ci.crt")
        admin("allow", "--agent", "docker-01", "--client-cert", "/control/worker.crt")
        password = secrets.token_hex(24)
        admin("create-user", "--username", "alice", "--role", "admin",
              "--password-file", "/dev/stdin", data=password.encode())
        up("control-a", "control-b", "control", "console")
        ca = compose("exec", "-T", "console", "cat", "/control/ca.pem")
        tls = ssl.create_default_context(cadata=ca.decode())
        headers = {"Content-Type": "application/json"}
        assert api("auth/session")["named_accounts_only"]
        api("auth/login", {"token": "x" * 64}, 401)
        api("logging/purge", {}, 401)
        api("auth/login", {"username": "alice", "password": password})
        api("logging/purge", {}, 403)
        api("artifacts", {"project_flow_json": "private-test-sentinel"}, 404)
        def ready_probe(expect_ok=True):
            result = subprocess.run(
                [*base, "-f", "compose.production.yaml", "-f", fixture,
                 "exec", "-T", "control", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8404/ready"],
                cwd=ROOT, env=env, timeout=15, capture_output=True)
            return (result.returncode == 0) == expect_ok

        assert api("authority")["production"] and not api("authority")["held"] and not api("authority")["restore_pending"]
        assert json.loads(compose("exec", "-T", "registry", "python", "-B", "registry_health.py"))["ready"]
        assert not json.loads(admin("hold-dispatch"))["ready"]
        assert api("authority")["held"]
        wait_for(lambda: ready_probe(False), "HAProxy 503 during dispatch hold", 20)
        assert json.loads(admin("resume-dispatch", "--reconciled"))["ready"]
        wait_for(lambda: ready_probe(True), "HAProxy 200 after dispatch resume", 20)
        assert not api("authority")["held"]
        assert not api("runs")["runs"] and not api("releases")["releases"]
        for job in ("sign", "publish", "approve", "register"):
            compose("run", "--rm", "-T", job)
        release, = api("releases")["releases"]
        digest = release["digest"]
        up("agent")
        api("schedules", {"schedule_id": "daily", "digest": digest, "every_seconds": 86400})
        wait_for(lambda: any(r["state"] == "done" for r in api("runs")["runs"]), "scheduled job")
        scheduled, = api("runs")["runs"]
        run_id = scheduled["run_id"]
        csv = compose("exec", "-T", "agent", "cat", f"/state/output/{run_id}/paid-orders.csv")
        assert csv == (ROOT / "crates/pipecraft-agent/fixtures/orders/expected.csv").read_bytes()
        print("Scheduled mTLS worker verified. Stopping the first API.", flush=True)
        compose("stop", "control-a")
        first = json.loads(compose("ps", "--all", "--format", "json", "control-a"))
        if isinstance(first, list):
            first, = first
        assert first["ExitCode"] == 0
        # The verified cache must not authorize an attempt during an outage.
        compose("stop", "registry")
        api("runs/enqueue", {"run_id": "second", "digest": digest})
        wait_for(lambda: api("runs/second")["run"]["state"] == "running", "pinned attempt")
        wait_for(lambda: b"private registry unavailable" in compose("logs", "--no-color", "agent"),
                 "private registry outage")
        assert api("runs/second")["run"]["state"] == "running"
        up("registry")
        wait_for(lambda: api("runs/second")["run"]["state"] == "done", "surviving API", 100)
        retry = api("runs/second")["run"]
        assert retry["attempt"] == 2 and retry["volume"] == scheduled["volume"]
        print("Registry recovered. Pinned retry completed via the surviving API.", flush=True)
        compose("stop", "agent")
        api("runs/enqueue", {"run_id": "uncertain", "digest": digest})
        assert probe("/runs/claim")["run_id"] == "uncertain"
        assert probe("/runs/uncertain/permit") == {"state": "committing"}
        # Fence by stopping the disposable primary before any promotion.
        compose("stop", "ledger")
        admin("ready", fail=True)
        compose("exec", "-T", "-u", "postgres", "standby", "pg_ctl", "promote", "-w")
        wait_for(lambda: sql("standby", "SELECT pg_is_in_recovery()") == b"f", "promoted primary")
        assert json.loads(admin("ready"))["ready"]
        wait_for(lambda: ready_probe(True), "HAProxy 200 after standby promotion", 20)
        assert probe("/runs/uncertain/permit") == {"state": "committing"}
        assert probe("/runs/claim") is None
        detail = api("runs/uncertain")
        assert [e["action"] for e in detail["events"]].count("committing") == 1
        assert api("runs/" + run_id)["run"]["state"] == "done"
        assert len(api("runs")["runs"]) == 3
        check = json.loads(compose("exec", "-T", "control-b", "python", "-B", "production_health.py", "api"))
        assert check["ready"] and check["committing"] == 1 and not check["dispatch_held"] and not check["restore_pending"]
        prom = compose("exec", "-T", "control-b", "python", "-B", "production_health.py", "api", "--prometheus").decode()
        assert 'pipecraft_ready{role="api"} 1' in prom and 'pipecraft_runs_committing{role="api"} 1' in prom
        assert sql("standby", "SELECT count(*) FROM pipecraft.runs WHERE schedule_id='daily'") == b"1"
        revoked = api("releases/revoke", {"tenant": "demo", "environment": "qa", "pool": "default",
                                          "binding": "v1", "release_id": "orders-v1"})
        assert revoked["revoked"]
        assert not [r for r in api("releases")["releases"] if r["enabled"]]
        print("Passed replica promotion with an outstanding grant and a single scheduled occurrence.", flush=True)
    finally:
        compose("down", "--volumes", "--rmi", "local", "--remove-orphans")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="pc-disposable-") as tmp:
        qualify(tmp)
