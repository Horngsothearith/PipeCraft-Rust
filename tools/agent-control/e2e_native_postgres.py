"""Exercise a native worker and its installed PostgreSQL ODBC driver on disposable data.

Run from source with PIPECRAFT_AGENT pointing to a native build. The PostgreSQL 16
container uses a random loopback port with verified TLS. Control and registry use
local test identities. No existing application or database is contacted.
"""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import unittest

import control
import private_registry
from e2e_postgres_publication import docker, ROOT
from test_control import OPENSSL, serving


@contextmanager
def registry_service(registry):
    with private_registry.Server(("127.0.0.1", 0), registry) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class NativePublisher(unittest.TestCase):
    def test_database_keyed_recovery(self):
        exe = Path(os.environ["PIPECRAFT_AGENT"]).resolve(strict=True)
        resources = ExitStack()
        self.addCleanup(resources.close)
        root = Path(resources.enter_context(tempfile.TemporaryDirectory())).resolve()
        pg = subprocess.run(
            ["docker", "run", "-d", "--rm", "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD",
             "--tmpfs", "/var/lib/postgresql/data", "postgres:16-alpine"],
            env=dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(24)), check=True,
            text=True, capture_output=True, timeout=120,
        ).stdout.strip()
        resources.callback(docker, "rm", "-f", pg)
        port = docker("port", pg, "5432/tcp").rsplit(":", 1)[1]
        deadline = time.monotonic() + 45
        while "accepting connections" not in docker(
                "exec", pg, "sh", "-c", "pg_isready -h 127.0.0.1 -U postgres || true"):
            if time.monotonic() > deadline:
                self.fail("database readiness timeout")
            time.sleep(0.3)

        def sql(stmt):
            return docker("exec", "-i", pg, "psql", "-U", "postgres", "-XAtq",
                          "-v", "ON_ERROR_STOP=1", data=stmt)

        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-days", "1", "-keyout", "server.key", "-out", "server.crt"],
                       cwd=root, check=True, capture_output=True, timeout=30)
        for name in ("server.crt", "server.key"):
            docker("exec", "-i", "-u", "postgres", pg, "sh", "-ec", 'umask 077; cat > "$1"',
                   "write", "/tmp/" + name, data=(root / name).read_text(encoding="ascii"))
        sql("""
            ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt';
            ALTER SYSTEM SET ssl_key_file = '/tmp/server.key';
            ALTER SYSTEM SET ssl = 'on';
            SELECT pg_reload_conf();
        """)
        sql((ROOT / "deploy/agent/postgres-publication.sql").read_text(encoding="utf-8"))
        env = dict(os.environ, PGSSLROOTCERT=str(root / "server.crt"),
                   TEST_PG_READ=secrets.token_hex(16), TEST_PG_WRITE=secrets.token_hex(16))
        sql(f"""
            CREATE ROLE pc_reader LOGIN PASSWORD '{env["TEST_PG_READ"]}';
            CREATE ROLE pc_writer LOGIN PASSWORD '{env["TEST_PG_WRITE"]}';
            CREATE TABLE incoming(id integer PRIMARY KEY, payload text);
            INSERT INTO incoming SELECT i, 'incoming-' || i FROM generate_series(1,1001) AS i;
            CREATE TABLE delivered(id integer PRIMARY KEY, payload text);
            INSERT INTO delivered VALUES (1, 'old');
            GRANT SELECT ON incoming TO pc_reader;
            GRANT SELECT, INSERT, UPDATE (payload) ON delivered TO pc_writer;
            GRANT USAGE ON SCHEMA pipecraft TO pc_writer;
            GRANT SELECT ON pipecraft.installation TO pc_writer;
            GRANT SELECT, INSERT ON pipecraft.receipts, pipecraft.progress TO pc_writer;
            ALTER TABLE pipecraft.progress ADD CONSTRAINT blocked CHECK (false);
        """)

        def agent(*args, fail=False):
            run = subprocess.run([exe, *args], env=env, cwd=root, timeout=75, capture_output=True)
            self.assertEqual(run.returncode == 0, not fail, run.stderr)
            return run.stdout

        flags = ("--pool", "database", "--allow-db", "--dev-loopback")
        ledger = control.Ledger(root / "scheduler.db")
        registry = private_registry.Registry(root / "registry").init()
        scope = ("demo", "qa", "database")
        worker_token = secrets.token_hex(24).encode()
        ledger.allow("node1", scope, "token", worker_token)
        host, ctrl_port = resources.enter_context(serving(ledger))
        url = resources.enter_context(registry_service(registry))
        ci, reviewer, worker = (root / name for name in ("ci", "reviewer", "node1"))
        for path, role in ((ci, "ci"), (reviewer, "approver"), (worker, "agent")):
            token = worker_token if role == "agent" else secrets.token_hex(24).encode()
            registry.allow(path.name, role, scope, "token", token, binding="v1" if role == "agent" else None)
            agent("init", "--root", path, "--agent", path.name, *flags,
                  "--endpoint", f"http://{host}:{ctrl_port}", "--private-registry-url", url)
            secret = path / "trust/token"
            secret.write_bytes(token)
            secret.chmod(0o600)
        for owner, role in ((ci, "release"), (reviewer, "approval")):
            pub = owner / "trust" / (role + ".pub")
            agent("keygen", "--private", owner / "key", "--public", pub)
            for state in (ci, reviewer, worker):
                if state != owner:
                    shutil.copy2(pub, state / "trust")
        config = worker / "agent.json"
        for name, login, password in (("reader", "pc_reader", "TEST_PG_READ"),
                                      ("writer", "pc_writer", "TEST_PG_WRITE")):
            profile = root / f"{name}.db.json"
            profile.write_text(json.dumps({
                "name": name, "provider": "PostgreSQL", "host": "127.0.0.1", "port": port, "useTls": True,
                "driver": "PostgreSQL Unicode(x64)" if os.name == "nt" else "PostgreSQL Unicode",
                "username": login, "passwordEnv": password, "database": "postgres",
            }), encoding="utf-8")
            agent("bind-connection", "--config", config, "--name", name, "--file", profile)
        job = root / "job.flow.json"
        job.write_text(json.dumps({"version": 1, "name": "Native keyed recovery", "steps": [
            {"component": "dbInput", "values": ["reader", "SELECT * FROM incoming ORDER BY id", "1001"]},
            {"component": "dbOutput", "values": ["writer", "public.delivered", "Upsert by key",
                                                   "100", "Show error", "id"]},
        ]}), encoding="utf-8")
        digest = json.loads(agent("pack", "--config", ci / "agent.json", "--project", job,
                                  "--key", ci / "key"))["digest"]
        agent("publish-private", "--config", ci / "agent.json", "--digest", digest,
              "--registry-url", url, "--from", ci / "registry" / digest)
        agent("approve", "--config", reviewer / "agent.json", "--digest", digest,
              "--registry-url", url, "--key", reviewer / "key")
        ledger.admin(control.parser().parse_args([
            "--db", str(ledger.path), "enqueue", "--run-id", "native", "--pool", "database",
            "--runtime", "db-v1", "--digest", digest,
        ]))
        once = ("serve", "--config", config, "--once")
        agent(*once, fail=True)
        pending = worker / "journal/pending.json"
        self.assertTrue(pending.exists(), ledger.admin(control.parser().parse_args(
            ["--db", str(ledger.path), "show", "--run-id", "native"])))
        self.assertEqual(json.loads(pending.read_bytes())["phase"], "granted")
        self.assertEqual(sql("SELECT payload FROM delivered"), "old")
        self.assertEqual(sql("SELECT count(*) FROM pipecraft.receipts"), "0")
        sql("ALTER TABLE pipecraft.progress DROP CONSTRAINT blocked; DELETE FROM incoming")
        agent(*once)
        agent(*once)
        self.assertFalse(pending.exists())
        self.assertEqual(sql("SELECT count(*) FROM delivered WHERE payload='incoming-' || id"), "1001")
        self.assertEqual(sql("SELECT row_count,source_rows FROM pipecraft.receipts "
                             "JOIN pipecraft.progress USING(run_id, output_id)"), "1001|1001")


if __name__ == "__main__":
    unittest.main(verbosity=2)
