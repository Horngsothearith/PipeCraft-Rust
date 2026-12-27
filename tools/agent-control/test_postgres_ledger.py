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
from unittest.mock import patch

import control
import control_center
import postgres_ledger
from test_control import OPENSSL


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
        cls.container = container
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
        name = self.database = "test_" + secrets.token_hex(6)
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

    def tls_config(self):
        root = self.file.parent
        (root / "req.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n")
        subprocess.run([OPENSSL, "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-config", "req.cnf", "-subj", "/CN=127.0.0.1", "-days", "1",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "server.key",
                        "-out", "server.crt"], cwd=root, check=True, capture_output=True, timeout=30)
        for name in ("server.key", "server.crt"):
            subprocess.run(["docker", "exec", "-i", "-u", "postgres", self.container,
                            "sh", "-ec", 'umask 077; cat > "$1"', "write", "/tmp/" + name],
                           input=(root / name).read_bytes(), check=True, timeout=10)
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute("ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt'")
            conn.execute("ALTER SYSTEM SET ssl_key_file = '/tmp/server.key'")
            conn.execute("ALTER SYSTEM SET ssl = on")
            conn.execute("SELECT pg_reload_conf()")
        config = self.psycopg.conninfo.make_conninfo(
            self.dsn, sslmode="verify-full", sslrootcert=(root / "server.crt").as_posix())
        for _ in range(40):
            try:
                with self.psycopg.connect(config):
                    self.file.write_text(config, encoding="utf-8")
                    return config
            except self.psycopg.OperationalError:
                time.sleep(0.1)
        self.fail("PostgreSQL test TLS listener unavailable")

    def command(self, *args, target=None):
        return control.execute(control.parser().parse_args(["--db", target or self.target, *args]))

    def copy_ledger(self, name):
        from psycopg import sql
        backup = subprocess.run(
            ["docker", "exec", self.container, "pg_dump", "-U", "postgres", "-Fc", self.database],
            check=True, capture_output=True, timeout=30).stdout
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_test").format(sql.Identifier(name)))
        subprocess.run(["docker", "exec", "-i", self.container, "pg_restore", "-U", "ledger_test",
                        "--no-owner", "--no-privileges", "--single-transaction", "--exit-on-error",
                        "-d", name], input=backup, check=True, timeout=30, capture_output=True)
        return self.psycopg.conninfo.make_conninfo(self.file.read_text(encoding="utf-8"), dbname=name)

    def test_production_requires_tls_writable_primary_and_explicit_bootstrap(self):
        with patch.dict(os.environ, PIPECRAFT_PRODUCTION="1", PIPECRAFT_AUTHORITY_ID=secrets.token_hex(16)):
            with self.assertRaisesRegex(control.Error, "^postgres_required$"):
                control.Ledger("local.db")
            with self.assertRaisesRegex(control.Error, "^verified_postgres_tls_required$"):
                self.command("init-ledger")
            config = self.tls_config()
            for patch_cfg, message in (
                (dict(sslmode="require"), "verified_postgres_tls_required"),
                (dict(host="/tmp"), "verified_postgres_tls_required"),
                (dict(host="bad.invalid", hostaddr="127.0.0.1"), "postgres_unavailable"),
                (dict(user="postgres", password=self.admin["password"]), "restricted_role_required"),
                (dict(options="-c default_transaction_read_only=on"), "postgres_unavailable"),
            ):
                self.file.write_text(self.psycopg.conninfo.make_conninfo(config, **patch_cfg), encoding="utf-8")
                with self.assertRaisesRegex(control.Error, "^" + message + "$"):
                    self.command("init-ledger")
            self.file.write_text(config, encoding="utf-8")
            with self.assertRaisesRegex(control.Error, "^init_ledger_required$"):
                self.ledger.allow_ci(SCOPE, CI, "csv-v1")
            self.assertTrue(self.command("init-ledger")["production"])
            self.assertTrue(self.command("init-ledger")["ready"])
            with patch.dict(os.environ, PIPECRAFT_AUTHORITY_ID=""):
                with self.assertRaisesRegex(control.Error, "^invalid_authority_config$"):
                    self.command("ready")
            with patch.dict(os.environ, PIPECRAFT_AUTHORITY_ID=secrets.token_hex(16)):
                for command in ("ready", "authority-status", "hold-dispatch", "init-ledger"):
                    with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
                        self.command(command)
            with self.assertRaisesRegex(control.Error, "^mtls_required$"):
                self.command("serve", "--dev-loopback")
            self.assertTrue(self.command("ready")["ready"])
            # The first named host is unavailable. libpq must find the live
            # primary rather than sending the caller back to a fallback DB.
            self.file.write_text(self.psycopg.conninfo.make_conninfo(
                config, host="127.0.0.1,127.0.0.1", port=f"1,{self.admin['port']}"), encoding="utf-8")
            self.assertTrue(self.command("ready")["ready"])
            self.file.write_text(config, encoding="utf-8")
            self.command("hold-dispatch")
            self.assertFalse(self.command("authority-status")["ready"])
            with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                self.command("ready")
            with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                self.restart().tick()
            self.assertTrue(self.command("resume-dispatch", "--reconciled")["ready"])
            with self.assertRaisesRegex(control.Error, "^invalid_password$"):
                control.validate_password("a" * 13)
            self.assertEqual(control.validate_password("a" * 14), "a" * 14)
            with patch("hashlib.pbkdf2_hmac", side_effect=AssertionError("overlong input hashed")):
                self.assertFalse(control.verify_password("a" * 129, "pbkdf2_sha256$10000$" + "1"*16 + "$" + "1"*64))
        with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
            self.command("ready")

    def test_production_fence_restore_drill_before_and_after_grant(self):
        old, new = secrets.token_hex(16), secrets.token_hex(16)
        config = self.tls_config()
        with patch.dict(os.environ, PIPECRAFT_PRODUCTION="1", PIPECRAFT_AUTHORITY_ID=old):
            self.command("init-ledger")
            self.provision()
            self.console.enqueue_run(dict(run_id="orders", digest=DIGEST))
            claim = self.post("node1", "/runs/claim")
            before = self.copy_ledger("before_" + secrets.token_hex(5))
            self.post("node1", "/runs/orders/permit", {"attempt": claim["attempt"]})
            after = self.copy_ledger("after_" + secrets.token_hex(5))
            self.command("hold-dispatch")
            status = self.command("authority-status")
            self.assertEqual(status["volumes"], [
                {"agent": "node1", "volume": "1" * 32}, {"agent": "node2", "volume": "2" * 32}])
            self.assertEqual(self.command("show", "--run-id", "orders")["state"], "committing")
            self.assertEqual(len(self.command("agents")), 2)
            with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                self.post("node1", "/runs/orders/finish", {"attempt": 1, "state": "done"})
            self.assertEqual(self.command("authority-status")["active"][0]["state"], "committing")

        first, second = [self.file.parent / f"worker-{i}.json" for i in (1, 2)]
        record = dict(run_id="orders", digest=DIGEST, binding="v1", runtime="csv-v1", attempt=1, phase="published")

        def report(records):
            first.write_text(json.dumps(dict(agent="node1", volume="1"*32, authority_id=new, records=records)))
            second.write_text(json.dumps(dict(agent="node2", volume="2"*32, authority_id=new, records=[])))

        resume = ["resume-dispatch", "--reconciled", "--inventory", str(first), "--inventory", str(second)]
        with patch.dict(os.environ, PIPECRAFT_PRODUCTION="1", PIPECRAFT_AUTHORITY_ID=new):
            for snapshot in (before, after):
                self.file.write_text(snapshot, encoding="utf-8")
                with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
                    self.command("init-ledger")
                with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
                    self.command("fence-restore", "--previous-authority", "unbound")
                self.command("fence-restore", "--previous-authority", old)
                self.assertEqual(self.command("authority-status")["volumes"], status["volumes"])
                self.assertEqual(self.command("list")[0]["run_id"], "orders")
                with patch.dict(os.environ, PIPECRAFT_AUTHORITY_ID=old):
                    with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
                        self.restart().tick()
                with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                    self.console.overview()
                with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                    self.post("node1", "/runs/orders/permit", {"attempt": 1})
                with self.assertRaisesRegex(control.Error, "^incomplete_volume_inventory$"):
                    self.command("resume-dispatch", "--reconciled")
                report([record])
                first.write_text(first.read_text().replace(new, old))
                with self.assertRaisesRegex(control.Error, "^stale_inventory$"):
                    self.command(*resume)
                report([dict(record, attempt=2)])
                with self.assertRaisesRegex(control.Error, "^conflicting_inventory$"):
                    self.command(*resume)
                if snapshot == before:
                    report([record])
                    with self.assertRaisesRegex(control.Error, "^grant_missing_from_backup$"):
                        self.command(*resume)
                    self.assertTrue(self.command("authority-status")["restore_pending"])
                else:
                    report([])
                    with self.assertRaisesRegex(control.Error, "^missing_publication_evidence$"):
                        self.command(*resume)
                    report([record])
                    self.assertTrue(self.command(*resume)["ready"])
                    self.post("node1", "/runs/orders/finish", {"attempt": 1, "state": "done"})
                    self.assertIsNone(self.post("node2", "/runs/claim"))
                    self.assertEqual(self.command("show", "--run-id", "orders")["state"], "done")
            self.file.write_text(config, encoding="utf-8")
            with self.assertRaisesRegex(control.Error, "^authority_mismatch$"):
                self.command("ready")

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

    def test_caught_sql_error_cannot_acknowledge_an_aborted_grant(self):
        self.provision()
        self.console.enqueue_run(dict(run_id="orders", digest=DIGEST))
        self.post("node1", "/runs/claim")
        with self.assertRaisesRegex(control.Error, "postgres_unavailable"):
            with self.ledger.transaction() as (db, now):
                db.execute("UPDATE runs SET state='committing', expires=NULL WHERE run_id='orders'")
                with self.assertRaises(self.psycopg.IntegrityError):
                    db.execute("UPDATE runs SET state='unknown' WHERE run_id='orders'")
        self.assertEqual(self.console.get_run("orders")["run"]["state"], "running")
        self.assertEqual(self.post("node1", "/runs/orders/permit", {"attempt": 1})["state"], "committing")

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
        logs = request("logs?run_id=r&action=claimed")
        self.assertEqual(logs["backend"], "postgresql")
        self.assertEqual(logs["logs"][0]["action"], "claimed")
        password = secrets.token_hex(16)
        request("users", dict(username="reviewer", role_id="viewer", password=password))
        request("auth/login", dict(username="reviewer", password=password))
        self.assertEqual(request("auth/me")["user"]["role_id"], "viewer")
        request("runs/enqueue", dict(run_id="blocked", digest=DIGEST), expected=403)
        request("users", expected=403)
        request("logging/config", expected=403)
        self.assertNotIn(password, json.dumps(request("logs?limit=100")))
        request("auth/login", dict(token=token))
        self.file.write_text("password=" + self.secret, encoding="utf-8")
        request("overview", expected=503)
        self.assertFalse((self.file.parent / "artifacts").exists())

    def test_upgrade_original_v1_without_losing_a_grant(self):
        # Build the pre-RBAC PostgreSQL layout without run diagnostics or
        # telemetry, then seed an interrupted commit from the original ledger.
        schema = control.SCHEMA.split("CREATE TABLE roles (")[0]
        before_metrics = schema.split(",\n    cpu_pct_x10 ")[0]
        schema = before_metrics + "\n);\nCREATE TABLE pools (" + schema.split("CREATE TABLE pools (")[1]
        schema = schema.replace(", error_message TEXT", "")
        with self.psycopg.connect(self.dsn) as conn:
            conn.execute("CREATE SCHEMA pipecraft")
            conn.execute("SET LOCAL search_path TO pipecraft, pg_temp")
            for sql in postgres_ledger._schema(schema, control.PRIVATE_SCHEMA):
                conn.execute(sql)
            conn.execute("CREATE TABLE ledger_schema(version INTEGER PRIMARY KEY)")
            conn.execute("INSERT INTO ledger_schema VALUES (1)")
            conn.execute("""INSERT INTO release_authorities (tenant,environment,pool,fingerprint,enabled,runtime)
                            VALUES ('demo','qa','default',%s,1,'csv-v1')""", (control.fingerprint(CI),))
            conn.execute("""INSERT INTO release_catalog
                            (tenant,environment,pool,release_id,digest,binding,runtime,issued,expires,registered_at,enabled)
                            VALUES ('demo','qa','default','orders',%s,'v1','csv-v1',1,1000,2,1)""", (DIGEST,))
            conn.execute("""INSERT INTO agents
                            (agent,tenant,environment,pool,auth,fingerprint,enabled,volume,os,arch,runtime,binding)
                            VALUES ('node1','demo','qa','default','cert',%s,1,%s,'linux','x86_64','csv-v1','v1')""",
                         (control.fingerprint(b"node1"), "1" * 32))
            conn.execute("""INSERT INTO runs
                            (run_id,tenant,environment,pool,digest,binding,os,due,state,attempt,owner,volume)
                            VALUES ('orders','demo','qa','default',%s,'v1','any',3,'committing',1,'node1',%s)""",
                         (DIGEST, "1" * 32))
            conn.execute("INSERT INTO events(at,action,run_id,agent,attempt) VALUES (3,'committing','orders','node1',1)")

        # Failing the first transaction must also roll back schema changes.
        with self.assertRaisesRegex(control.Error, "abort_upgrade"):
            with self.ledger.transaction() as (db, now):
                self.assertTrue(db.execute("SELECT * FROM roles").fetchall())
                raise control.Error(409, "abort_upgrade")
        with self.psycopg.connect(self.dsn) as conn:
            self.assertEqual(conn.execute("SELECT version FROM pipecraft.ledger_schema").fetchone(), (1,))
            self.assertEqual(conn.execute("SELECT to_regclass('pipecraft.roles')").fetchone(), (None,))
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(lambda _: self.restart().tick(), range(3)))
        with self.ledger.transaction() as (db, now):
            self.assertEqual(db.execute("SELECT version FROM ledger_schema").fetchone()["version"],
                             postgres_ledger.SCHEMA_VERSION)
            self.assertIsNone(db.execute("SELECT error_message FROM runs").fetchone()["error_message"])
        self.assertEqual(self.console.get_run("orders")["run"]["state"], "committing")
        self.assertEqual(len(self.console.list_roles()["roles"]), len(control.DEFAULT_ROLES))
        self.post("node1", "/runs/orders/finish", {"attempt": 1, "state": "done"})
        self.assertEqual([r["action"] for r in self.console.get_run("orders")["events"]], ["done", "committing"])
        self.assertEqual(self.console.list_logs(run_id="orders")["logs"][0]["action"], "done")
        self.assertIsNone(self.post("node1", "/runs/claim", {"metrics": {"cpu_pct_x10": 123}}))
        self.assertEqual(self.console.list_agents()["agents"][0]["metrics"]["cpu_pct"], 12.3)

    def test_user_role_token_and_additive_migrations(self):
        self.provision()
        self.console.save_role({"role_id": "qa", "name": "QA", "permissions": ["overview:read"]})
        password = secrets.token_hex(16)
        self.console.create_user({"username": "alice", "role_id": "qa", "password": password})
        _, token, expires = self.console.login_user("alice", password, issue_token=True)
        self.assertEqual(expires, int(self.now) + control.USER_TOKEN_TTL_SECONDS)
        for version in (2, 3):
            with self.ledger.transaction() as (db, now):
                db.execute("UPDATE roles SET permissions_json='[]' WHERE role_id='admin'")
                db.execute("UPDATE ledger_schema SET version=?", (version,))
            roles = {r["role_id"]: r for r in self.console.list_roles()["roles"]}
            self.assertIn("logging:manage", roles["admin"]["permissions"])
            self.assertEqual(roles["qa"]["permissions"], ["overview:read"])
            self.assertEqual(roles["qa"]["user_count"], 1)
            self.assertEqual(self.console.authenticate_user_token(token)["username"], "alice")
        self.console.save_role({"role_id": "qa", "name": "QA", "permissions": ["overview:read", "runs:write"]})
        self.assertIn("runs:write", self.console.authenticate_user_token(token)["permissions"])
        self.console.set_user_password("alice", {"password": secrets.token_hex(16)})
        self.assertIsNone(self.console.authenticate_user_token(token))
        self.assertNotIn("password_hash", json.dumps(self.console.list_users()))
        self.console.delete_user("alice")
        self.console.delete_role("qa")
        with self.ledger.transaction() as (db, now):
            self.assertFalse(db.execute("SELECT 1 FROM user_tokens").fetchall())

    def test_log_values_filters_and_metrics(self):
        self.provision()
        self.console.enqueue_run(dict(run_id="orders", digest=DIGEST))
        self.post("node1", "/runs/claim", {"metrics": {"cpu_pct_x10": 456, "ram_used_mb": 512,
                                                      "ram_total_mb": 1024, "cpu_cores": 2}})
        self.post("node1", "/runs/orders/renew", {"attempt": 1, "metrics": {"load_1m_x100": 123}})
        metrics = self.console.list_agents()["agents"][0]["metrics"]
        self.assertEqual((metrics["cpu_pct"], metrics["ram_pct"], metrics["load_1m"]), (45.6, 50.0, 1.23))
        with self.assertRaisesRegex(control.Error, "fixed_error_code_required"):
            self.post("node1", "/runs/orders/finish", {"attempt": 1, "state": "failed",
                                                        "code": "timeout", "message": "private-row-canary"})
        self.post("node1", "/runs/orders/finish", {"attempt": 1, "state": "failed", "code": "timeout"})
        self.assertNotIn("private-row-canary", json.dumps(self.console.get_run("orders")))
        self.assertNotIn("private-row-canary", json.dumps(self.console.list_logs()))
        for store in ("active", "local"):
            result = self.console.list_logs(store=store, run_id="orders", limit=2)
            self.assertEqual(result["backend"], "postgresql")
            self.assertIn("PostgreSQL", result["target_label"])
            self.assertEqual(result["total"], 3)
            self.assertEqual([row["action"] for row in result["logs"]], ["failed", "claimed"])
            self.assertIsInstance(result["logs"][0]["id"], int)
            self.assertEqual(result["logs"][0]["at_ms"], int(self.now * 1000))
        row = self.console.list_logs(search="orders", level="error", agent="node1")["logs"][0]
        self.assertEqual((row["run_id"], row["actor"]), ("orders", "node1"))
        with self.assertRaisesRegex(control.Error, "abort_test"):
            with self.ledger.transaction() as (db, now):
                control.event(db, now, "cancelled", agent="node1")
                raise control.Error(409, "abort_test")
        self.assertEqual(self.console.list_logs(action="cancelled")["total"], 0)
        self.assertEqual(self.console.list_events(action="cancelled")["events"], [])

    def test_private_studio_preferences_exclude_customer_bindings(self):
        self.provision()
        principal = control_center.OPERATOR_PRINCIPAL
        marker = "private-test-value"
        blocked = [
            {"contexts": {"sample": marker}},
            {"connections": [{"name": "source", "provider": "PostgreSQL", "host": marker}]},
            {"publish_defaults": {"sync_local_db_bindings": True}},
            {"publish_defaults": {"bundle_db_connections": True}},
        ]
        for config in blocked:
            with self.assertRaisesRegex(control.Error, "private_bindings_required"):
                self.console.save_studio_config(principal, {"config": config})
        saved = self.console.save_studio_config(principal, {
            "config": {"preferences": {"dark_mode": True}, "publish_defaults": {"pair_local_keys": True}}
        })
        self.assertTrue(saved["private_registry"])
        self.assertTrue(saved["effective"]["preferences"]["dark_mode"])
        self.assertFalse(saved["effective"]["publish_defaults"]["pair_local_keys"])
        with self.ledger.transaction() as (db, now):
            stored = db.execute("SELECT config_json FROM studio_configs").fetchall()
            self.assertEqual(len(stored), 1)
            self.assertNotIn(marker, stored[0]["config_json"])
            # Old config rows must no longer return connections or contexts.
            db.execute("UPDATE studio_configs SET config_json=?", (json.dumps({**blocked[0], **blocked[1]}),))
        self.assertNotIn(marker, json.dumps(self.console.get_studio_config(principal)))
        self.assertNotIn(marker, json.dumps(self.console.list_logs()))

    def test_authority_api_release_revoke_ha_ready_and_health_prometheus(self):
        import importlib.util

        authority_id = secrets.token_hex(16)
        self.tls_config()
        with patch.dict(os.environ, PIPECRAFT_PRODUCTION="1", PIPECRAFT_AUTHORITY_ID=authority_id):
            self.command("init-ledger")
            self.provision()
            token = secrets.token_hex(20)
            sessions = control_center.SessionStore(hashlib.sha256(token.encode()).hexdigest())
            server = control_center.ControlCenterServer(("127.0.0.1", 0), self.console, sessions)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 5)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            ready_srv = control.ReadinessServer(("127.0.0.1", 0), self.restart(), cert_path=None)
            ready_thread = threading.Thread(target=ready_srv.serve_forever, daemon=True)
            ready_thread.start()
            self.addCleanup(ready_thread.join, 5)
            self.addCleanup(ready_srv.server_close)
            self.addCleanup(ready_srv.shutdown)

            def probe_ready():
                conn = HTTPConnection(*ready_srv.server_address, timeout=5)
                try:
                    conn.request("GET", "/ready")
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read())
                finally:
                    conn.close()

            auth = {}

            def request(path, body=None, expected=200, headers_override=None):
                conn = HTTPConnection(*server.server_address, timeout=10)
                try:
                    headers = {"Content-Type": "application/json", **(auth if headers_override is None else headers_override)}
                    conn.request("GET" if body is None else "POST", "/api/" + path,
                                 None if body is None else json.dumps(body), headers)
                    resp = conn.getresponse()
                    data = resp.read()
                    self.assertEqual(resp.status, expected, data)
                    payload = json.loads(data)
                    if path == "auth/login":
                        auth["Cookie"] = resp.getheader("Set-Cookie").split(";")[0]
                        auth["X-PipeCraft-CSRF"] = payload["csrf_token"]
                    return payload
                finally:
                    conn.close()

            # Ready when authority valid and not held
            self.assertEqual(probe_ready(), (200, {"ready": True}))

            # Check production_health.py db.authority fields and --prometheus export
            health_path = Path(__file__).resolve().parents[2] / "deploy" / "agent" / "docker" / "production_health.py"
            spec = importlib.util.spec_from_file_location("production_health_pg", health_path)
            prod_health = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(prod_health)
            with self.ledger.transaction() as (db, _):
                self.assertFalse(db.authority["held"])
                self.assertFalse(db.authority["restore_pending"])
            with patch.object(control, "Ledger", return_value=self.restart()), \
                 patch.object(prod_health, "_expires_within", return_value=False), \
                 patch.object(prod_health.socket, "create_connection"):
                hdata = prod_health.check("api")
            self.assertTrue(hdata["ready"])
            self.assertFalse(hdata["dispatch_held"])
            self.assertFalse(hdata["restore_pending"])
            prom = prod_health.format_prometheus(hdata)
            self.assertIn('pipecraft_dispatch_held{role="api"} 0', prom)
            self.assertIn('pipecraft_restore_pending{role="api"} 0', prom)

            # Create named admin & viewer users
            request("auth/login", dict(token=token))
            admin_pw = secrets.token_hex(16)
            viewer_pw = secrets.token_hex(16)
            request("users", dict(username="ops_admin", role_id="admin", password=admin_pw))
            request("users", dict(username="ops_viewer", role_id="viewer", password=viewer_pw))

            # Authority status works while NOT held
            st = request("authority")
            self.assertTrue(st["production"])
            self.assertFalse(st["held"])
            self.assertFalse(st["restore_pending"])
            self.assertEqual(st["pinned_volumes"], 2)
            self.assertEqual(st["committing_runs"], 0)
            self.assertEqual(st["expiring_approvals_7d"], 1)

            # Sign in as named admin before hold, then confirm GET /api/authority STILL returns 200 while held
            request("auth/login", dict(username="ops_admin", password=admin_pw))
            self.command("hold-dispatch")
            self.assertEqual(probe_ready(), (503, {"ready": False}))
            held_st = request("authority")
            self.assertTrue(held_st["held"])
            self.assertFalse(held_st["restore_pending"])
            self.command("resume-dispatch", "--reconciled")
            self.assertEqual(probe_ready(), (200, {"ready": True}))

            # POST /api/releases/revoke checks CSRF, permission, 404, disables catalog row, logs event
            revoke_body = dict(tenant="demo", environment="qa", pool="default", binding="v1", release_id="r1")
            request("releases/revoke", revoke_body, expected=403, headers_override={"Cookie": auth["Cookie"]})
            request("auth/login", dict(username="ops_viewer", password=viewer_pw))
            request("releases/revoke", revoke_body, expected=403)
            request("auth/login", dict(username="ops_admin", password=admin_pw))
            request("releases/revoke", dict(revoke_body, release_id="missing"), expected=404)
            res = request("releases/revoke", revoke_body)
            self.assertEqual(res, {"revoked": True, "release_id": "r1", "binding": "v1"})
            self.assertEqual(len(self.console.list_events(action="release_revoked")["events"]), 1)
            rel_rows = request("releases")["releases"]
            self.assertEqual(rel_rows[0]["enabled"], 0)
