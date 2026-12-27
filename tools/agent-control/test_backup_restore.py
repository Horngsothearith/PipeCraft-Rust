"""Unit and PostgreSQL 16 integration tests for backup_restore.py."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import backup_restore
import control


OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
SCOPE = ("demo", "qa", "default")
CI = b"ci-backup-leaf"
DIGEST = "d" * 64


def _docker(*args, env=None):
    return subprocess.run(
        ["docker", *args],
        check=True,
        text=True,
        capture_output=True,
        timeout=90,
        env=env,
    ).stdout.strip()


class _FakeTx:
    def __init__(self, authority_id, volumes, active_runs):
        self.authority = {
            "authority_id": authority_id,
            "held": False,
            "restore_pending": False,
        }
        self._volumes = volumes
        self._active_runs = active_runs

    def execute(self, sql_text, _params=()):
        class _Res:
            def __init__(self, rows):
                self._rows = rows

            def fetchall(self):
                return self._rows

        if "FROM agents" in sql_text:
            return _Res(self._volumes)
        if "FROM runs" in sql_text:
            return _Res(self._active_runs)
        raise AssertionError(f"unexpected SQL: {sql_text}")


class BackupRestoreUnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def _run(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = backup_restore.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def _write_valid_bundle(self):
        out_dir = self.root / "bak"
        out_dir.mkdir(exist_ok=True)
        dump_name = "ledger-20261227T060000Z-a1b2c3d4.dump"
        dump_bytes = b"PGDMP-synthetic-test-payload"
        dump_path = out_dir / dump_name
        dump_path.write_bytes(dump_bytes)
        digest = hashlib.sha256(dump_bytes).hexdigest()
        (out_dir / f"{dump_name}.sha256").write_text(f"{digest}  {dump_name}\n", encoding="ascii")
        manifest = {
            "authority_id": "1" * 32,
            "dump_file": dump_name,
            "dump_sha256": digest,
            "created_at": "2026-12-27T06:00:00Z",
            "volumes": [{"agent": "worker1", "volume": "2" * 32}],
            "active_runs": [
                {
                    "run_id": "orders",
                    "owner": "worker1",
                    "volume": "2" * 32,
                    "attempt": 1,
                    "state": "committing",
                }
            ],
        }
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        return manifest_path, dump_path, manifest

    def test_verify_valid_and_tamper_detection(self):
        manifest_path, dump_path, manifest = self._write_valid_bundle()
        code, out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 0, msg=out + err)
        res = json.loads(out)
        self.assertTrue(res["valid"])
        self.assertEqual(res["authority_id"], "1" * 32)

        # Tamper dump bytes
        dump_path.write_bytes(b"PGDMP-tampered-bytes")
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("dump_hash_mismatch", err)

        # Restore dump, tamper sidecar
        manifest_path, dump_path, manifest = self._write_valid_bundle()
        sidecar = manifest_path.parent / f"{manifest['dump_file']}.sha256"
        sidecar.write_text(f"{'0' * 64}  {manifest['dump_file']}\n", encoding="ascii")
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("sha256_sidecar_mismatch", err)

    def test_verify_rejects_unknown_fields_traversal_and_duplicates(self):
        manifest_path, _dump_path, manifest = self._write_valid_bundle()

        # Unknown extra field
        bad = dict(manifest, extra_field="unexpected")
        manifest_path.write_text(json.dumps(bad), encoding="utf-8")
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("invalid_manifest_schema", err)

        # Missing field
        missing = dict(manifest)
        del missing["active_runs"]
        manifest_path.write_text(json.dumps(missing), encoding="utf-8")
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("invalid_manifest_schema", err)

        # Duplicate key
        raw_dup = (
            '{"authority_id":"' + "1" * 32 + '","authority_id":"' + "1" * 32 + '",'
            '"dump_file":"a.dump","dump_sha256":"' + "0" * 64 + '",'
            '"created_at":"2026-12-27T06:00:00Z","volumes":[],"active_runs":[]}'
        )
        manifest_path.write_text(raw_dup, encoding="utf-8")
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("duplicate_manifest_key", err)

        # Path traversal and Windows device names
        for bad_name in ("../escape.dump", "sub/a.dump", "sub\\a.dump", "/etc/passwd", "C:\\x.dump", "CON.dump", ".hidden.dump"):
            trav = dict(manifest, dump_file=bad_name)
            manifest_path.write_text(json.dumps(trav), encoding="utf-8")
            code, _out, err = self._run("verify", "--manifest", str(manifest_path))
            self.assertEqual(code, 1, msg=bad_name)
            self.assertIn("invalid_dump_file", err)

    def test_verify_rejects_symlink_dump(self):
        manifest_path, dump_path, _manifest = self._write_valid_bundle()
        outside = self.root / "real.dump"
        outside.write_bytes(dump_path.read_bytes())
        dump_path.unlink()
        try:
            os.symlink(outside, dump_path)
        except OSError:
            dump_path.write_bytes(outside.read_bytes())
            real_lstat = Path.lstat

            def fake_lstat(path_self, *args, **kwargs):
                res = real_lstat(path_self, *args, **kwargs)
                if path_self.name == dump_path.name:
                    return os.stat_result((
                        stat.S_IFLNK | 0o777, res.st_ino, res.st_dev, res.st_nlink,
                        res.st_uid, res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime,
                    ))
                return res

            with patch.object(Path, "lstat", fake_lstat):
                code, _out, err = self._run("verify", "--manifest", str(manifest_path))
            self.assertEqual(code, 1)
            self.assertIn("symlink_not_allowed", err)
            return
        code, _out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 1)
        self.assertIn("symlink_not_allowed", err)

    def test_backup_passes_conninfo_via_env_never_argv_and_no_secret_in_manifest(self):
        secret_pw = "SENTINEL_PG_PASSWORD_778899"
        auth_id = "a" * 32
        dsn_file = self.root / "ledger.dsn"
        dsn_file.write_text(
            f"host=ledger-a.internal port=5432 dbname=pipecraft user=ledger_app "
            f"password={secret_pw} sslmode=verify-full sslrootcert=/etc/ca.pem\n",
            encoding="utf-8",
        )
        out_dir = self.root / "backups"
        captured = {}

        def fake_run(argv, env=None, **_kwargs):
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            file_idx = argv.index("--file") + 1
            Path(argv[file_idx]).write_bytes(b"PGDMP-mocked-dump")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        @contextlib.contextmanager
        def fake_tx(_self, *, create=False, operation=None, previous=None):
            self.assertFalse(create)
            self.assertEqual(operation, "inspect")
            yield _FakeTx(
                auth_id,
                [{"agent": "worker1", "volume": "2" * 32}],
                [{"run_id": "orders", "owner": "worker1", "volume": "2" * 32, "attempt": 1, "state": "committing"}],
            ), 2_000_000_000.0

        with (
            patch.dict(os.environ, {
                "PIPECRAFT_PRODUCTION": "1",
                "PIPECRAFT_AUTHORITY_ID": auth_id,
                "PGSERVICE": "stale-service",
                "PGPASSFILE": "/stale/passfile",
            }, clear=False),
            patch.object(control.Ledger, "transaction", fake_tx),
            patch.object(backup_restore.subprocess, "run", fake_run),
        ):
            code, out, err = self._run("backup", "--db", f"@{dsn_file}", "--out-dir", str(out_dir))

        self.assertEqual(code, 0, msg=out + err)
        self.assertNotIn(secret_pw, " ".join(captured["argv"]))
        self.assertNotIn(secret_pw, out + err)
        self.assertEqual(captured["env"]["PGHOST"], "ledger-a.internal")
        self.assertEqual(captured["env"]["PGPORT"], "5432")
        self.assertEqual(captured["env"]["PGDATABASE"], "pipecraft")
        self.assertEqual(captured["env"]["PGUSER"], "ledger_app")
        self.assertEqual(captured["env"]["PGPASSWORD"], secret_pw)
        self.assertEqual(captured["env"]["PGSSLMODE"], "verify-full")
        self.assertEqual(captured["env"]["PGSSLROOTCERT"], "/etc/ca.pem")
        self.assertNotIn("PGSERVICE", captured["env"])
        self.assertNotIn("PGPASSFILE", captured["env"])

        manifest_path = out_dir / "manifest.json"
        raw_manifest = manifest_path.read_text(encoding="utf-8")
        self.assertNotIn(secret_pw, raw_manifest)
        self.assertEqual(set(json.loads(raw_manifest).keys()), backup_restore.MANIFEST_KEYS)

        # Verify succeeds on freshly created bundle
        code, out, err = self._run("verify", "--manifest", str(manifest_path))
        self.assertEqual(code, 0, msg=out + err)
        self.assertTrue(json.loads(out)["valid"])

    def test_backup_cleans_partial_dump_on_pg_dump_failure(self):
        secret_pw = "SENTINEL_FAIL_PW_12345"
        dsn_file = self.root / "ledger.dsn"
        dsn_file.write_text(
            f"host=127.0.0.1 port=5432 dbname=pipecraft user=ledger_app "
            f"password={secret_pw} sslmode=verify-full sslrootcert=/etc/ca.pem\n",
            encoding="utf-8",
        )
        out_dir = self.root / "backups-fail"

        def fake_fail(argv, env=None, **_kwargs):
            file_idx = argv.index("--file") + 1
            Path(argv[file_idx]).write_bytes(b"partial")
            return subprocess.CompletedProcess(argv, 1, b"", secret_pw.encode("utf-8"))

        @contextlib.contextmanager
        def fake_tx(_self, **_kwargs):
            yield _FakeTx("b" * 32, [], []), 2_000_000_000.0

        with (
            patch.dict(os.environ, {"PIPECRAFT_PRODUCTION": "1", "PIPECRAFT_AUTHORITY_ID": "b" * 32}, clear=False),
            patch.object(control.Ledger, "transaction", fake_tx),
            patch.object(backup_restore.subprocess, "run", fake_fail),
        ):
            code, out, err = self._run("backup", "--db", f"@{dsn_file}", "--out-dir", str(out_dir))

        self.assertEqual(code, 1)
        self.assertNotIn(secret_pw, out + err)
        self.assertEqual(list(out_dir.glob("*.dump")), [])

    def test_reconcile_reholds_if_ready_fails_after_resume(self):
        dsn_file = self.root / "ledger.dsn"
        dsn_file.write_text("dbname=pipecraft\n", encoding="utf-8")
        calls = []

        def fake_admin(_self, args):
            calls.append(args.command)
            if args.command == "fence-restore":
                return {"ready": False, "production": True, "restore_pending": True}
            if args.command == "resume-dispatch":
                return {"ready": True, "production": True, "restore_pending": False}
            if args.command == "ready":
                raise control.Error(503, "postgres_unavailable")
            if args.command == "hold-dispatch":
                return {"ready": False, "production": True, "restore_pending": False}
            raise AssertionError(args.command)

        with patch.object(control.Ledger, "admin", fake_admin):
            code, out, err = self._run("reconcile", "--db", f"@{dsn_file}", "--previous-authority", "1" * 32)
        self.assertEqual(code, 1, msg=out + err)
        self.assertEqual(calls, ["fence-restore", "resume-dispatch", "ready", "hold-dispatch"])
        payload = json.loads(out)
        self.assertFalse(payload["ready"])
        self.assertTrue(payload["re_held"])


@unittest.skipUnless(
    os.environ.get("PIPECRAFT_TEST_POSTGRES") == "1",
    "set PIPECRAFT_TEST_POSTGRES=1 to test a disposable PostgreSQL instance",
)
class BackupRestorePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg import sql
        cls.psycopg = psycopg
        password = secrets.token_hex(20)
        name = "pipecraft-backup-test-" + secrets.token_hex(6)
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
        self.dbname = "bak_" + secrets.token_hex(6)
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_test").format(sql.Identifier(self.dbname)))
        self.dsn = self.psycopg.conninfo.make_conninfo(
            **dict(
                self.admin,
                user="ledger_test",
                password=self.secret,
                dbname=self.dbname,
                sslmode="verify-full",
                sslrootcert=self.server_crt,
            )
        )
        self.dsn_file = self.root / "ledger.dsn"
        self.dsn_file.write_text(self.dsn + "\n", encoding="utf-8")
        self.target = f"@{self.dsn_file}"

    def _run(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = backup_restore.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def _make_pg_dump_wrapper(self):
        wrapper_py = self.root / "pg_dump_wrap.py"
        wrapper_py.write_text(
            "import os, subprocess, sys\n"
            "args = sys.argv[1:]\n"
            "out_file = args[args.index('--file') + 1]\n"
            "db = os.environ['PGDATABASE']\n"
            "user = os.environ['PGUSER']\n"
            "pw = os.environ.get('PGPASSWORD', '')\n"
            "res = subprocess.run(\n"
            f"    ['docker', 'exec', '-e', 'PGPASSWORD=' + pw, '{self.container}',\n"
            "     'pg_dump', '-U', user, '--format=custom', '--no-owner', '--no-privileges', db],\n"
            "    check=True, capture_output=True, timeout=60)\n"
            "open(out_file, 'wb').write(res.stdout)\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            shim = self.root / "pg_dump_wrap.cmd"
            shim.write_text(f'@"{sys.executable}" "{wrapper_py}" %*\r\n', encoding="utf-8")
            return str(shim)
        shim = self.root / "pg_dump_wrap.sh"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{wrapper_py}" "$@"\n', encoding="utf-8")
        shim.chmod(0o700)
        return str(shim)

    def _restore_into_new_db(self, dump_bytes):
        from psycopg import sql
        new_db = "res_" + secrets.token_hex(6)
        with self.psycopg.connect(**self.admin, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_test").format(sql.Identifier(new_db)))
        subprocess.run(
            [
                "docker", "exec", "-i", self.container,
                "pg_restore", "-U", "ledger_test",
                "--no-owner", "--no-privileges", "--single-transaction", "--exit-on-error",
                "-d", new_db,
            ],
            input=dump_bytes,
            check=True,
            capture_output=True,
            timeout=60,
        )
        return self.psycopg.conninfo.make_conninfo(self.dsn, dbname=new_db)

    def test_real_postgres_backup_verify_and_fenced_restore_reconcile(self):
        old_auth = secrets.token_hex(16)
        new_auth = secrets.token_hex(16)
        wrapper = self._make_pg_dump_wrapper()
        now = int(time.time())

        with patch.dict(os.environ, {"PIPECRAFT_PRODUCTION": "1", "PIPECRAFT_AUTHORITY_ID": old_auth}, clear=False):
            ledger = control.Ledger(self.target, lease=60, attempts=2, clock=None)
            ledger.admin(control.parser().parse_args(["--db", self.target, "init-ledger"]))
            ledger.allow_ci(SCOPE, CI, "csv-v1")
            ledger.register_release(CI, dict(
                tenant="demo", environment="qa", pool="default",
                release_id="r1", digest=DIGEST, runtime="csv-v1",
                binding="v1", issued=now - 30, expires=now + 86400 * 30,
            ))
            for i, agent in enumerate(("node1", "node2"), 1):
                ledger.allow(agent, SCOPE, "cert", agent.encode())
                ledger.request(
                    agent, "cert", agent.encode(), "POST", "/agents/register",
                    dict(
                        tenant="demo", environment="qa", pool="default", binding="v1",
                        os="linux", arch="x86_64", runtime="csv-v1", volume=str(i) * 32,
                    ),
                )
            ledger.admin(control.parser().parse_args([
                "--db", self.target, "enqueue", "--run-id", "orders", "--digest", DIGEST,
            ]))
            claim = ledger.request("node1", "cert", b"node1", "POST", "/runs/claim", {})

            # Backup BEFORE permit grant
            before_dir = self.root / "bak-before"
            code, out, err = self._run("backup", "--db", self.target, "--out-dir", str(before_dir), "--pg-dump", wrapper)
            self.assertEqual(code, 0, msg=out + err)
            before_info = json.loads(out)
            self.assertEqual(before_info["authority_id"], old_auth)
            self.assertEqual(before_info["volume_count"], 2)
            self.assertEqual(before_info["active_run_count"], 1)

            # Verify BEFORE backup manifest
            code, out, err = self._run("verify", "--manifest", str(before_dir / "manifest.json"))
            self.assertEqual(code, 0, msg=out + err)
            self.assertTrue(json.loads(out)["valid"])

            # Grant permit, then backup AFTER grant
            ledger.request("node1", "cert", b"node1", "POST", "/runs/orders/permit", {"attempt": claim["attempt"]})
            after_dir = self.root / "bak-after"
            code, out, err = self._run("backup", "--db", self.target, "--out-dir", str(after_dir), "--pg-dump", wrapper)
            self.assertEqual(code, 0, msg=out + err)
            after_info = json.loads(out)

        before_bytes = (before_dir / before_info["dump_file"]).read_bytes()
        after_bytes = (after_dir / after_info["dump_file"]).read_bytes()
        before_dsn = self._restore_into_new_db(before_bytes)
        after_dsn = self._restore_into_new_db(after_bytes)

        inv1 = self.root / "worker-1.json"
        inv2 = self.root / "worker-2.json"
        pub_record = {
            "run_id": "orders", "digest": DIGEST, "binding": "v1",
            "runtime": "csv-v1", "attempt": 1, "phase": "published",
        }
        inv1.write_text(json.dumps({"agent": "node1", "volume": "1" * 32, "authority_id": new_auth, "records": [pub_record]}))
        inv2.write_text(json.dumps({"agent": "node2", "volume": "2" * 32, "authority_id": new_auth, "records": []}))

        with patch.dict(os.environ, {"PIPECRAFT_PRODUCTION": "1", "PIPECRAFT_AUTHORITY_ID": new_auth}, clear=False):
            # Restoring BEFORE grant with published worker evidence MUST fail and stay held
            self.dsn_file.write_text(before_dsn + "\n", encoding="utf-8")
            code, out, err = self._run(
                "reconcile", "--db", self.target, "--previous-authority", old_auth,
                "--inventory", str(inv1), "--inventory", str(inv2),
            )
            self.assertEqual(code, 1, msg=out + err)
            res = json.loads(out)
            self.assertFalse(res["ready"])
            self.assertEqual(res["steps"][1]["error"], "grant_missing_from_backup")
            with self.assertRaisesRegex(control.Error, "^dispatch_held$"):
                control.Ledger(self.target, clock=None).admin(
                    control.parser().parse_args(["--db", self.target, "ready"])
                )

            # Restoring AFTER grant with stale authority inventory MUST fail and stay held
            self.dsn_file.write_text(after_dsn + "\n", encoding="utf-8")
            stale_inv1 = self.root / "worker-1-stale.json"
            stale_inv1.write_text(inv1.read_text().replace(new_auth, old_auth))
            code, out, err = self._run(
                "reconcile", "--db", self.target, "--previous-authority", old_auth,
                "--inventory", str(stale_inv1), "--inventory", str(inv2),
            )
            self.assertEqual(code, 1, msg=out + err)
            self.assertEqual(json.loads(out)["steps"][1]["error"], "stale_inventory")

            # Restoring AFTER grant with valid matching inventories succeeds and marks ready
            # Note: after the previous fence-restore rotated authority to new_auth,
            # restore a clean copy of after_bytes to exercise the full 3-step reconcile path.
            after_clean_dsn = self._restore_into_new_db(after_bytes)
            self.dsn_file.write_text(after_clean_dsn + "\n", encoding="utf-8")
            code, out, err = self._run(
                "reconcile", "--db", self.target, "--previous-authority", old_auth,
                "--inventory", str(inv1), "--inventory", str(inv2),
            )
            self.assertEqual(code, 0, msg=out + err)
            res = json.loads(out)
            self.assertTrue(res["ready"])
            self.assertEqual([s["step"] for s in res["steps"]], ["fence-restore", "resume-dispatch", "ready"])
            self.assertTrue(all(s["ok"] for s in res["steps"]))


if __name__ == "__main__":
    unittest.main()
