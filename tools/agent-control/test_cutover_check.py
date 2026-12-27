"""Unit and PostgreSQL 16 integration tests for cutover_check.py."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import control
import cutover_check
import private_registry


OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
SCOPE = ("demo", "qa", "default")
CI = b"ci-cutover-leaf"


def _docker(*args, env=None):
    return subprocess.run(
        ["docker", *args],
        check=True,
        text=True,
        capture_output=True,
        timeout=90,
        env=env,
    ).stdout.strip()


def _signed_release(project_bytes, runtime="csv-v1", has_connections=False):
    digest = hashlib.sha256(project_bytes).hexdigest()
    record = {"digest": digest, "runtime": runtime, "inputs": [], "db_bindings": [], "output": "out.csv"}
    conn_bytes = None
    if has_connections:
        conn_bytes = b'{"db":{"name":"db"}}'
        record["connections_sha256"] = hashlib.sha256(conn_bytes).hexdigest()
    release_bytes = json.dumps(
        {"record": record, "signature": "aa" * 64},
        separators=(",", ":"),
    ).encode("utf-8")
    return digest, release_bytes, conn_bytes


def _signed_approval(digest, issued, expires, binding="v1"):
    return json.dumps(
        {
            "record": {
                "digest": digest,
                "scope": {"tenant": "demo", "environment": "qa", "pool": "default", "binding": binding},
                "issued": int(issued),
                "expires": int(expires),
            },
            "signature": "bb" * 64,
        },
        separators=(",", ":"),
    ).encode("utf-8")


class CutoverCheckUnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def _run(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cutover_check.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def _make_legacy_db(self, *, schedules=0, running=0, committing=0):
        path = self.root / f"legacy-{secrets.token_hex(4)}.db"
        ledger = control.Ledger(path, lease=15, attempts=2, clock=lambda: 1000.0)
        with ledger.transaction(create=True) as (db, _now):
            for i in range(schedules):
                db.execute(
                    """INSERT INTO schedules(schedule_id,tenant,environment,pool,digest,binding,os,
                       first_due,next_due,every_seconds,enabled)
                       VALUES(?,?,?,?,?,'v1','any',1000,1000,60,1)""",
                    (f"s{i}", *SCOPE, "a" * 64),
                )
            for i in range(running):
                db.execute(
                    """INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,state,expires)
                       VALUES(?,?,?,?,?,'v1','any',1000,'running',1060)""",
                    (f"r{i}", *SCOPE, "a" * 64),
                )
            for i in range(committing):
                db.execute(
                    """INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,state)
                       VALUES(?,?,?,?,?,'v1','any',1000,'committing')""",
                    (f"c{i}", *SCOPE, "a" * 64),
                )
        return path

    def _make_registry(self, *, token_principal=False, with_connections=False):
        reg_root = self.root / f"reg-{secrets.token_hex(4)}"
        reg = private_registry.Registry(reg_root, clock=lambda: 1_700_000_000.0).init()
        ci_auth = "token" if token_principal else "cert"
        ci_cred = b"ci-token-value-1234567890" if token_principal else b"ci-cert-der"
        app_cred = b"app-cert-der"
        ci_who = reg.allow("ci-1", "ci", SCOPE, ci_auth, ci_cred)
        app_who = reg.allow("app-1", "approver", SCOPE, "cert", app_cred)
        project = b'{"version":2,"name":"Orders","steps":[],"links":[]}'
        digest, release_bytes, conn_bytes = _signed_release(project, has_connections=with_connections)
        reg.publish_bundle(
            reg.authenticate(ci_auth, ci_cred, ci_who["principal"]),
            digest,
            project,
            release_bytes,
            conn_bytes,
        )
        approval = _signed_approval(digest, 1_700_000_000 - 10, 1_700_000_000 + 86400 * 30)
        reg.approve_digest(
            reg.authenticate("cert", app_cred, app_who["principal"]),
            digest,
            approval,
        )
        return reg_root, digest

    def test_requires_at_least_one_check(self):
        code, _out, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("no_check_requested", err)

    def test_legacy_db_clean_and_blockers(self):
        clean_db = self._make_legacy_db()
        before = clean_db.read_bytes()
        code, out, err = self._run("--legacy-db", str(clean_db), "--json")
        self.assertEqual(code, 0, msg=out + err)
        self.assertTrue(json.loads(out)["ready"])
        self.assertEqual(clean_db.read_bytes(), before)

        dirty_db = self._make_legacy_db(schedules=2, running=1, committing=1)
        code, out, err = self._run("--legacy-db", str(dirty_db), "--json")
        self.assertEqual(code, 2, msg=out + err)
        codes = {b["code"] for b in json.loads(out)["blockers"]}
        self.assertEqual(
            codes,
            {"legacy_enabled_schedules", "legacy_running_runs", "legacy_committing_runs"},
        )

    def test_csv_compare_match_mismatch_and_no_row_leaks(self):
        hdr_secret = "SECRET_HEADER_COL_SSN"
        val_secret = "SECRET_CUSTOMER_VALUE_999_88_7777"
        legacy = self.root / "legacy.csv"
        prod = self.root / "prod.csv"
        legacy.write_text(f"id,{hdr_secret}\n1,{val_secret}\n", encoding="utf-8")
        prod.write_text(f"id,{hdr_secret}\n1,{val_secret}\n", encoding="utf-8")

        code, out, err = self._run("--compare-csv", str(legacy), str(prod), "--json")
        self.assertEqual(code, 0, msg=out + err)
        self.assertNotIn(hdr_secret, out + err)
        self.assertNotIn(val_secret, out + err)
        pair = json.loads(out)["checks"]["compare_csv"][0]
        self.assertTrue(pair["byte_match"])
        self.assertTrue(pair["header_match"])
        self.assertEqual(pair["legacy_row_count"], 1)

        # Same header/row count, different cell value
        prod.write_text(f"id,{hdr_secret}\n1,{val_secret}_DIFF\n", encoding="utf-8")
        code, out, err = self._run("--compare-csv", str(legacy), str(prod), "--json")
        self.assertEqual(code, 2)
        self.assertNotIn(hdr_secret, out + err)
        self.assertNotIn(val_secret, out + err)
        self.assertEqual({b["code"] for b in json.loads(out)["blockers"]}, {"csv_content_mismatch"})

        # Header mismatch + row count mismatch (also verify text mode leaks nothing)
        prod.write_text("id,OTHER_SECRET_HDR\n1,A\n2,B\n", encoding="utf-8")
        code, out, err = self._run("--compare-csv", str(legacy), str(prod))
        self.assertEqual(code, 2)
        self.assertNotIn(hdr_secret, out + err)
        self.assertNotIn(val_secret, out + err)
        self.assertNotIn("OTHER_SECRET_HDR", out + err)
        self.assertIn("csv_header_mismatch", out)
        self.assertIn("csv_row_count_mismatch", out)

    def test_registry_clean_and_blockers(self):
        clean_root, digest = self._make_registry()
        code, out, err = self._run("--registry-root", str(clean_root), "--json")
        self.assertEqual(code, 0, msg=out + err)
        data = json.loads(out)
        self.assertTrue(data["ready"])
        self.assertEqual(data["checks"]["registry"]["releases_checked"], 1)
        self.assertEqual(data["checks"]["registry"]["approvals_checked"], 1)

        # Token principal + bundled connections
        dirty_root, _ = self._make_registry(token_principal=True, with_connections=True)
        code, out, err = self._run("--registry-root", str(dirty_root), "--json")
        self.assertEqual(code, 2)
        codes = {b["code"] for b in json.loads(out)["blockers"]}
        self.assertEqual(
            codes,
            {"registry_enabled_token_principals", "registry_bundled_connections"},
        )

        # Tampered blob hash + unexpected connections.json
        proj = clean_root / "blobs" / digest / "project.flow.json"
        proj.write_bytes(b'{"tampered":true}')
        (clean_root / "blobs" / digest / "connections.json").write_bytes(b"{}")
        code, out, err = self._run("--registry-root", str(clean_root), "--json")
        self.assertEqual(code, 2)
        codes = {b["code"] for b in json.loads(out)["blockers"]}
        self.assertIn("registry_blob_hash_mismatch", codes)
        self.assertIn("registry_unexpected_connections", codes)

    def test_registry_calls_native_verify_integrity_when_present(self):
        clean_root, _ = self._make_registry()
        with patch.object(
            private_registry.Registry,
            "verify_integrity",
            return_value={"ok": False},
            create=True,
        ):
            code, out, err = self._run("--registry-root", str(clean_root), "--json")
        self.assertEqual(code, 2, msg=out + err)
        data = json.loads(out)
        self.assertTrue(data["checks"]["registry"]["used_native_verify_integrity"])
        self.assertIn("registry_integrity_failed", {b["code"] for b in data["blockers"]})

    def test_target_db_requires_production_mode(self):
        dsn_file = self.root / "ledger.dsn"
        dsn_file.write_text("dbname=pipecraft\n", encoding="utf-8")
        with patch.dict(os.environ, {"PIPECRAFT_PRODUCTION": "0"}, clear=False):
            code, out, err = self._run("--target-db", f"@{dsn_file}", "--json")
        self.assertEqual(code, 2, msg=out + err)
        self.assertIn("production_mode_required", {b["code"] for b in json.loads(out)["blockers"]})


@unittest.skipUnless(
    os.environ.get("PIPECRAFT_TEST_POSTGRES") == "1",
    "set PIPECRAFT_TEST_POSTGRES=1 to test a disposable PostgreSQL instance",
)
class CutoverCheckPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg import sql
        cls.psycopg = psycopg
        password = secrets.token_hex(20)
        name = "pipecraft-cutover-test-" + secrets.token_hex(6)
        container = _docker(
            "run", "--rm", "-d", "--name", name, "-e", "POSTGRES_PASSWORD",
            "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data",
            "postgres:16-alpine",
            env=dict(os.environ, POSTGRES_PASSWORD=password),
        )
        cls.addClassCleanup(_docker, "rm", "-f", container)
        cls.container = container
        port = int(_docker("port", container, "5432/tcp").split(":")[-1])
        cls.admin = dict(
            host="127.0.0.1", port=port, user="postgres", password=password,
            dbname="postgres", connect_timeout=2, sslmode="disable",
        )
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

        cls.tls_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tls_dir.cleanup)
        root = Path(cls.tls_dir.name)
        (root / "req.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="utf-8")
        subprocess.run(
            [
                OPENSSL, "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                "-config", "req.cnf", "-subj", "/CN=127.0.0.1", "-days", "1",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", "server.key", "-out", "server.crt",
            ],
            cwd=root,
            check=True,
            capture_output=True,
            timeout=30,
        )
        for fname in ("server.key", "server.crt"):
            subprocess.run(
                [
                    "docker", "exec", "-i", "-u", "postgres", container,
                    "sh", "-ec", 'umask 077; cat > "$1"', "write", "/tmp/" + fname,
                ],
                input=(root / fname).read_bytes(),
                check=True,
                timeout=10,
            )
        with psycopg.connect(**cls.admin, autocommit=True) as conn:
            conn.execute("ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt'")
            conn.execute("ALTER SYSTEM SET ssl_key_file = '/tmp/server.key'")
            conn.execute("ALTER SYSTEM SET ssl = on")
            conn.execute("SELECT pg_reload_conf()")
        cls.server_crt = (root / "server.crt").as_posix()

    def setUp(self):
        from psycopg import sql
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        dbname = "cutover_" + secrets.token_hex(6)
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_test").format(sql.Identifier(dbname)))
        self.dsn_file = self.root / "ledger.dsn"
        dsn = self.psycopg.conninfo.make_conninfo(
            **dict(
                self.admin,
                user="ledger_test",
                password=self.secret,
                dbname=dbname,
                sslmode="verify-full",
                sslrootcert=self.server_crt,
            )
        )
        self.dsn_file.write_text(dsn + "\n", encoding="utf-8")
        self.target = f"@{self.dsn_file}"
        self.authority_id = secrets.token_hex(16)

    def _run(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cutover_check.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_postgres_production_cutover_gates_and_ready_pass(self):
        env = {"PIPECRAFT_PRODUCTION": "1", "PIPECRAFT_AUTHORITY_ID": self.authority_id}
        with patch.dict(os.environ, env, clear=False):
            ledger = control.Ledger(self.target, lease=15, attempts=2, clock=None)
            ledger.admin(control.parser().parse_args(["--db", self.target, "init-ledger"]))

            # Missing admin and active releases
            code, out, err = self._run("--target-db", self.target, "--json")
            self.assertEqual(code, 2, msg=out + err)
            codes = {b["code"] for b in json.loads(out)["blockers"]}
            self.assertIn("target_no_enabled_admin", codes)
            self.assertIn("target_no_active_releases", codes)

            # Create admin user, CI, release expiring soon (< 7 days), and no online worker
            pw_file = self.root / "admin.pw"
            pw_file.write_text("StrongAdminPassphrase!1234", encoding="utf-8")
            ledger.admin(control.parser().parse_args([
                "--db", self.target, "create-user",
                "--username", "site-admin", "--role", "admin",
                "--password-file", str(pw_file),
            ]))
            ledger.allow_ci(SCOPE, CI, "csv-v1")
            digest = "c" * 64
            now = int(time.time())
            ledger.register_release(CI, dict(
                tenant="demo", environment="qa", pool="default",
                release_id="orders-v1", digest=digest, runtime="csv-v1",
                binding="v1", issued=now - 60, expires=now + 3 * 86400,
            ))

            code, out, err = self._run("--target-db", self.target, "--min-approval-days", "7", "--json")
            self.assertEqual(code, 2, msg=out + err)
            codes = {b["code"] for b in json.loads(out)["blockers"]}
            self.assertEqual(codes, {"target_release_expiring_soon", "target_missing_online_worker"})

            # Renew approval past 7 days and register online non-draining worker
            ledger.register_release(CI, dict(
                tenant="demo", environment="qa", pool="default",
                release_id="orders-v1", digest=digest, runtime="csv-v1",
                binding="v1", issued=now - 30, expires=now + 30 * 86400,
            ))
            ledger.allow("worker-01", SCOPE, "cert", b"worker-01-cert")
            ledger.request(
                "worker-01", "cert", b"worker-01-cert", "POST", "/agents/register",
                dict(
                    tenant="demo", environment="qa", pool="default", binding="v1",
                    os="linux", arch="x86_64", runtime="csv-v1", volume="1" * 32,
                ),
            )

            # Held dispatch must fail cutover check
            ledger.admin(control.parser().parse_args(["--db", self.target, "hold-dispatch"]))
            code, out, err = self._run("--target-db", self.target, "--json")
            self.assertEqual(code, 2)
            self.assertIn("target_dispatch_held", {b["code"] for b in json.loads(out)["blockers"]})

            # Resume and verify full pass
            ledger.admin(control.parser().parse_args(["--db", self.target, "resume-dispatch", "--reconciled"]))
            code, out, err = self._run("--target-db", self.target, "--min-approval-days", "7", "--json")
            self.assertEqual(code, 0, msg=out + err)
            payload = json.loads(out)
            self.assertTrue(payload["ready"])
            self.assertEqual(payload["checks"]["target_db"]["enabled_admins"], 1)
            self.assertEqual(payload["checks"]["target_db"]["active_releases"], 1)
            self.assertEqual(payload["checks"]["target_db"]["enabled_token_agents"], 0)


if __name__ == "__main__":
    unittest.main()
