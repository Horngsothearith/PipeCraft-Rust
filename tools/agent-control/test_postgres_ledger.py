"""PostgreSQL integration tests, opt in with PIPECRAFT_TEST_POSTGRES=1.

Uses a disposable, loopback-only PostgreSQL 16 container and a non-superuser
ledger owner. No external DSN, existing container or persistent volume is used.
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import control
import control_center


SCOPE = ("demo", "qa", "default")
CI = b"ci-test-leaf"
DIGEST = "a" * 64


def docker(*args, env=None):
    return subprocess.run(["docker", *args], check=True, text=True, capture_output=True,
                          timeout=90, env=env).stdout.strip()


@unittest.skipUnless(os.environ.get("PIPECRAFT_TEST_POSTGRES") == "1",
                     "set PIPECRAFT_TEST_POSTGRES=1 to test a disposable PostgreSQL instance")
class PostgresLedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg import sql
        cls.psycopg = psycopg
        password = secrets.token_hex(20)
        name = "pipecraft-ledger-test-" + secrets.token_hex(6)
        container = docker("run", "--rm", "-d", "--name", name, "-e", "POSTGRES_PASSWORD",
                           "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data",
                           "postgres:16-alpine", env=dict(os.environ, POSTGRES_PASSWORD=password))
        cls.addClassCleanup(docker, "rm", "-f", container)
        port = int(docker("port", container, "5432/tcp").split(":")[-1])
        cls.admin = dict(host="127.0.0.1", port=port, user="postgres", password=password,
                         dbname="postgres", connect_timeout=2, sslmode="disable")
        cls.secret = secrets.token_hex(20)
        deadline = time.monotonic() + 40
        while True:
            try:
                with psycopg.connect(**cls.admin) as conn:
                    conn.execute(sql.SQL("CREATE USER ledger_test PASSWORD {}").format(sql.Literal(cls.secret)))
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.25)

    def setUp(self):
        from psycopg import sql
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / "ledger secret.dsn"
        self.target = "@" + str(self.file)
        name = "test_" + secrets.token_hex(6)
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_test").format(sql.Identifier(name)))
        self.dsn = self.psycopg.conninfo.make_conninfo(
            **dict(self.admin, user="ledger_test", password=self.secret, dbname=name))
        self.file.write_text(self.dsn + "\n", encoding="utf-8")
        self.now = 2_300_000_000.125  # Beyond signed 32-bit epoch seconds
        self.ledger = self.restart()
        self.console = control_center.ControlCenterService(self.ledger)

    def restart(self):
        return control.Ledger(self.target, lease=15, attempts=2, clock=lambda: self.now)

    def provision(self):
        self.ledger.allow_ci(SCOPE, CI, "csv-v1")
        self.release = dict(tenant="demo", environment="qa", pool="default", release_id="r1",
                            digest=DIGEST, runtime="csv-v1", binding="v1",
                            issued=int(self.now) - 30, expires=int(self.now) + 3600)
        self.ledger.register_release(CI, self.release)
        for i, agent in enumerate(("node1", "node2"), 1):
            self.ledger.allow(agent, SCOPE, "cert", agent.encode())
            self.post(agent, "/agents/register",
                      dict(tenant="demo", environment="qa", pool="default", binding="v1",
                           os="windows" if i == 1 else "linux", arch="x86_64",
                           runtime="csv-v1", volume=str(i) * 32))

    def post(self, agent, path, body=None):
        return self.restart().request(agent, "cert", agent.encode(), "POST", path, body or {})

    def test_initialization_rollback_clock_and_version(self):
        with self.assertRaisesRegex(control.Error, "missing_database"):
            self.ledger.tick()
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(control_center.ensure_db_initialized, [self.target] * 4))
        with control.Ledger(self.target).transaction() as (db, now):
            self.assertTrue(db.private_mode)
            self.assertLess(abs(now - time.time()), 30)
            self.assertEqual(db.execute("SHOW synchronous_commit").fetchone()["synchronous_commit"], "on")
        with self.assertRaisesRegex(control.Error, "abort_test"):
            with self.ledger.transaction() as (db, now):
                control.event(db, now, "rollback")
                raise control.Error(409, "abort_test")
        self.assertEqual(self.console.list_events()["events"], [])
        with self.ledger.transaction() as (db, now):
            db.execute("UPDATE ledger_schema SET version=999")
        with self.assertRaisesRegex(control.Error, "unsupported_database"):
            control_center.ensure_db_initialized(self.target)

    def test_refuse_unrelated_schema_and_invalid_dsn(self):
        with self.psycopg.connect(self.dsn) as conn:
            conn.execute("CREATE SCHEMA pipecraft")
        with self.assertRaisesRegex(control.Error, "unexpected_database"):
            self.ledger.allow_ci(SCOPE, CI, "csv-v1")
        for data in ("", "password=" + self.secret, "x" * 16385, b"bad\0dsn".decode()):
            self.file.write_text(data, encoding="utf-8")
            with self.assertRaisesRegex(control.Error, "^invalid_postgres_config$"):
                self.ledger.tick()
        self.file.unlink()
        with self.assertRaisesRegex(control.Error, "invalid_postgres_config"):
            self.ledger.tick()
        self.assertFalse(self.file.exists())

    def test_console_readiness_and_safe_driver_errors(self):
        args = [sys.executable, "-B", str(Path(control_center.__file__)), "serve", "--db", self.target]
        result = subprocess.run(args, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr), {"error": "missing_database"})
        self.file.write_text(self.dsn.replace(self.secret, "invalid" + self.secret), encoding="utf-8")
        result = subprocess.run(args, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr), {"error": "postgres_unavailable"})
        self.assertNotIn(self.secret.encode(), result.stderr + result.stdout)

    def test_storage_guards_catalog_and_runtime_even_for_direct_sql(self):
        self.provision()
        self.console.register_job(dict(job_id="j", digest=DIGEST, name="orders"))
        self.console.create_schedule(dict(schedule_id="s", digest=DIGEST, every_seconds=100))
        self.console.enqueue_run(dict(run_id="r", digest=DIGEST))
        for sql in ("UPDATE jobs SET digest='missing'", "UPDATE schedules SET binding='unknown'",
                    "UPDATE runs SET pool='other'", "UPDATE runs SET runtime='db-v1'",
                    "UPDATE agents SET auth='token'", "UPDATE release_catalog SET runtime='db-v1'"):
            with self.assertRaises(self.psycopg.IntegrityError):
                with self.psycopg.connect(self.dsn) as conn:
                    conn.execute("SET LOCAL search_path TO pipecraft, pg_temp")
                    conn.execute(sql)
        self.assertEqual(self.post("node1", "/runs/claim")["run_id"], "r")

    def test_concurrent_claim_expiry_volume_and_permit_recovery(self):
        self.provision()
        self.console.enqueue_run(dict(run_id="orders", digest=DIGEST))
        gate = threading.Barrier(8)

        def claim(agent):
            gate.wait(timeout=10)
            return agent, self.post(agent, "/runs/claim")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(claim, ["node1", "node2"] * 4))
        winners = [(agent, job) for agent, job in results if job]
        self.assertEqual(len(winners), 1)
        owner, job = winners[0]
        peer = "node2" if owner == "node1" else "node1"
        self.assertEqual((job["run_id"], job["attempt"]), ("orders", 1))
        run = self.console.get_run("orders")["run"]
        self.assertEqual(run["expires"], self.now + 15)
        self.assertEqual(run["volume"], owner[-1] * 32)
        self.now += 1.25
        self.post(owner, "/runs/orders/renew", {"attempt": 1})
        self.now += 15
        self.assertIsNone(self.post(peer, "/runs/claim"))
        self.assertEqual(self.post(owner, "/runs/claim")["attempt"], 2)
        with self.assertRaisesRegex(control.Error, "stale_attempt"):
            self.post(owner, "/runs/orders/permit", {"attempt": 1})
        self.post(owner, "/runs/orders/permit", {"attempt": 2})
        self.now += 86400
        self.assertEqual(self.console.cancel_run("orders")["state"], "committing")
        self.assertEqual(self.post(owner, "/runs/orders/permit", {"attempt": 2})["state"], "committing")
        for _ in range(2):
            self.post(owner, "/runs/orders/finish", {"attempt": 2, "state": "done"})
        self.assertEqual(self.console.get_run("orders")["run"]["state"], "done")
        self.assertEqual(len(self.console.list_events(action="done")["events"]), 1)

    def test_cancel_and_permit_have_one_winner(self):
        self.provision()
        self.console.enqueue_run(dict(run_id="race", digest=DIGEST))
        self.post("node1", "/runs/claim")
        gate = threading.Barrier(2)

        def permit():
            gate.wait(timeout=10)
            try:
                return self.post("node1", "/runs/race/permit", {"attempt": 1})["state"]
            except control.Error as exc:
                self.assertEqual(exc.code, "lease_lost")
                return "cancelled"

        with ThreadPoolExecutor(max_workers=1) as pool:
            outcome = pool.submit(permit)
            gate.wait(timeout=10)
            self.assertEqual(self.console.cancel_run("race")["state"], outcome.result())
        self.assertEqual(self.console.get_run("race")["run"]["state"], outcome.result())

    def test_occurrence_uniqueness_and_fifo(self):
        self.provision()
        self.console.set_pool_policy(dict(strategy="fifo"))
        self.console.enqueue_run(dict(run_id="z", digest=DIGEST))
        self.console.enqueue_run(dict(run_id="a", digest=DIGEST))
        self.console.create_schedule(dict(schedule_id="daily", digest=DIGEST, every_seconds=86400))
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: self.restart().tick(), range(8)))
        self.assertEqual(self.post("node1", "/runs/claim")["run_id"], "z")
        self.assertEqual(self.post("node2", "/runs/claim")["run_id"], "a")
        rows = self.console.list_runs()["runs"]
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["schedule_id"] for r in rows], ["daily", None, None])
        self.assertEqual(self.console.list_schedules()["schedules"][0]["next_due"], int(self.now) + 86400)
        with self.assertRaisesRegex(control.Error, "run_id_conflict"):
            self.console.enqueue_run(dict(run_id="a", due=100, digest=DIGEST))
        result = subprocess.run([sys.executable, "-B", str(Path(control.__file__)),
                                 "--db", self.target, "list"], check=True, capture_output=True)
        self.assertEqual(json.loads(result.stdout), rows)
        self.assertNotIn(self.secret.encode(), result.stdout + result.stderr)

    def test_release_registration_rotation_and_revocation(self):
        self.provision()
        self.ledger.register_release(CI, self.release)
        self.assertEqual(len(self.console.list_events(action="release_registered")["events"]), 1)
        with self.assertRaisesRegex(control.Error, "invalid_release"):
            self.ledger.register_release(CI, dict(self.release, project="private data"))
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.ledger.register_release(b"node1", self.release)
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.ledger.register_release(CI, dict(self.release, tenant="other"))
        with self.assertRaisesRegex(control.Error, "release_id_conflict"):
            self.ledger.register_release(CI, dict(self.release, digest="d" * 64))
        with self.assertRaisesRegex(control.Error, "identity_in_use"):
            self.ledger.allow("node3", SCOPE, "cert", CI)
        with self.assertRaisesRegex(control.Error, "identity_in_use"):
            self.ledger.allow_ci(SCOPE, b"node1", "csv-v1")
        with self.assertRaisesRegex(control.Error, "pool_runtime_conflict"):
            self.ledger.allow_ci(SCOPE, b"new-db", "db-v1")
        with self.assertRaisesRegex(control.Error, "pool_runtime_conflict"):
            self.ledger.register_release(CI, dict(self.release, runtime="db-v1"))
        with self.assertRaisesRegex(control.Error, "mtls_required"):
            self.ledger.allow("node3", SCOPE, "token", b"bad")
        with self.assertRaisesRegex(control.Error, "not_found"):
            self.ledger.request("node1", "cert", b"node1", "GET", f"/artifacts/{DIGEST}/release.json", {})
        with self.assertRaisesRegex(control.Error, "unregistered_release"):
            self.console.enqueue_run(dict(run_id="u", digest="d" * 64))
        with self.assertRaisesRegex(control.Error, "unregistered_release"):
            self.console.create_schedule(dict(schedule_id="u", digest="d" * 64, every_seconds=100))
        with self.assertRaisesRegex(control.Error, "unregistered_release"):
            self.console.register_job(dict(job_id="u", name="unregistered", digest="d" * 64))
        with self.assertRaisesRegex(control.Error, "runtime_mismatch"):
            self.console.enqueue_run(dict(run_id="m", digest=DIGEST, runtime="db-v1"))
        self.console.enqueue_run(dict(run_id="a", digest=DIGEST))
        self.console.enqueue_run(dict(run_id="b", digest=DIGEST))
        self.ledger.allow_ci(SCOPE, b"new-ci", "csv-v1")
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.ledger.register_release(CI, self.release)
        self.ledger.admin(control.parser().parse_args(["--db", self.target, "revoke-ci"]))
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.ledger.register_release(b"new-ci", self.release)
        self.ledger.allow_ci(SCOPE, b"new-ci", "csv-v1")
        self.now += 3601
        self.assertIsNone(self.post("node1", "/runs/claim"))
        fresh = dict(self.release, issued=int(self.now), expires=int(self.now) + 3600)
        self.ledger.register_release(b"new-ci", fresh)
        self.assertEqual(self.post("node1", "/runs/claim")["run_id"], "a")
        args = control.parser().parse_args(["--db", self.target, "revoke-release", "--release-id", "r1"])
        self.ledger.admin(args)
        with self.assertRaisesRegex(control.Error, "inactive_release"):
            self.post("node1", "/runs/a/permit", {"attempt": 1})
        self.assertIsNone(self.post("node2", "/runs/claim"))
        with self.assertRaisesRegex(control.Error, "release_conflict"):
            self.ledger.register_release(b"new-ci", fresh)

    def test_separate_pool_enforces_database_runtime(self):
        self.provision()
        self.ledger.allow_ci(("demo", "qa", "database"), b"db-ci", "db-v1")
        self.ledger.register_release(b"db-ci", dict(self.release, runtime="db-v1", pool="database",
                                                    release_id="d1", digest="d" * 64))
        self.ledger.allow("dbnode", ("demo", "qa", "database"), "cert", b"dbnode")
        db_agent = dict(tenant="demo", environment="qa", pool="database", binding="v1",
                        os="linux", arch="x86_64", volume="3" * 32, runtime="db-v1", runtimes=["db-v1"])
        with self.assertRaisesRegex(control.Error, "pool_runtime_conflict"):
            self.post("dbnode", "/agents/register", dict(db_agent, runtimes=["db-v1", "csv-v1"]))
        self.post("dbnode", "/agents/register", db_agent)
        self.console.enqueue_run(dict(run_id="db", digest="d" * 64, pool="database"))
        self.assertIsNone(self.post("node1", "/runs/claim"))
        self.assertEqual(self.post("dbnode", "/runs/claim")["runtime"], "db-v1")

    def test_approval_expiry_before_grant_does_not_block_newer_jobs(self):
        self.provision()
        self.console.enqueue_run(dict(run_id="inflight", digest=DIGEST))
        self.console.create_schedule(dict(schedule_id="daily", digest=DIGEST, every_seconds=86400,
                                          due=self.release["expires"]))
        self.now = self.release["expires"] - 1
        self.assertEqual(self.post("node1", "/runs/claim")["run_id"], "inflight")
        self.now += 1
        with self.assertRaisesRegex(control.Error, "inactive_release"):
            self.post("node1", "/runs/inflight/permit", {"attempt": 1})
        self.assertIsNone(self.post("node2", "/runs/claim"))
        self.ledger.register_release(CI, dict(self.release, release_id="next", digest="b" * 64,
                                              issued=self.now, expires=self.now + 3600))
        self.console.enqueue_run(dict(run_id="next", digest="b" * 64))
        self.assertEqual(self.post("node2", "/runs/claim")["run_id"], "next")
        pending = self.console.list_runs(state="queued")["runs"]
        self.assertEqual([r["schedule_id"] for r in pending], ["daily"])

    def test_authenticated_console_with_separate_scheduler(self):
        self.provision()
        token = secrets.token_hex(20)
        sessions = control_center.SessionStore(hashlib.sha256(token.encode()).hexdigest())
        server = control_center.ControlCenterServer(("127.0.0.1", 0), self.console, sessions)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        auth = {}

        def request(path, body=None, expected=200):
            conn = HTTPConnection(*server.server_address, timeout=10)
            try:
                headers = {"Content-Type": "application/json", **auth}
                conn.request("GET" if body is None else "POST", "/api/" + path,
                             None if body is None else json.dumps(body), headers)
                response = conn.getresponse()
                data = response.read()
                self.assertEqual(response.status, expected, data)
                self.assertNotIn(self.secret.encode(), data)
                self.assertNotIn(b"fingerprint", data)
                payload = json.loads(data)
                if path == "auth/login":
                    auth["Cookie"] = response.getheader("Set-Cookie").split(";")[0]
                    auth["X-PipeCraft-CSRF"] = payload["csrf_token"]
                return payload
            finally:
                conn.close()

        request("overview", expected=401)
        request("auth/login", dict(token=token))
        self.assertEqual(request("releases")["releases"][0]["digest"], DIGEST)
        with self.ledger.transaction() as (db, now):
            self.assertIsNone(db.execute("SELECT to_regclass('pipecraft.artifacts') AS t").fetchone()["t"])
        request("artifacts", dict(project_flow_json="private data"), expected=404)
        request(f"artifacts/{DIGEST}/project.flow.json", expected=404)
        request("jobs", dict(job_id="orders", name="Orders ? 50% 'Ω'", digest=DIGEST))
        self.assertEqual(request("jobs")["jobs"][0]["name"], "Orders ? 50% 'Ω'")
        request("runs/enqueue", dict(job_id="orders", run_id="r"))
        self.assertEqual(self.post("node1", "/runs/claim")["run_id"], "r")
        overview = request("overview")
        self.assertTrue(overview["private_registry"])
        self.assertEqual(overview["summary"]["runs_by_state"]["running"], 1)
        self.assertEqual(request("runs?state=running&limit=1")["runs"][0]["owner"], "node1")
        self.assertEqual(request("runs/r/cancel", {})["state"], "cancelled")
        self.file.write_text("password=" + self.secret, encoding="utf-8")
        request("overview", expected=503)
        self.assertFalse((self.file.parent / "artifacts").exists())
