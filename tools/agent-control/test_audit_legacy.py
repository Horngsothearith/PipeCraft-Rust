"""Unit tests for offline legacy secret and SQLite audit tool."""

import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

import audit_legacy
import control


class AuditLegacyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def _run(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = audit_legacy.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def _assert_no_secrets(self, text, sentinels):
        for secret in sentinels:
            self.assertNotIn(secret, text, f"secret sentinel leaked into output")

    def _create_sqlite(self, path):
        ledger = control.Ledger(path, lease=15, attempts=2, clock=lambda: 1000.0)
        with ledger.transaction(create=True):
            pass
        return ledger

    def test_requires_at_least_one_target(self):
        code, _out, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("no_scan_target", err)

    def test_nonexistent_path_returns_error(self):
        missing = self.root / "does-not-exist"
        code, _out, _err = self._run("--workspace", str(missing))
        self.assertEqual(code, 1)
        code, _out, _err = self._run("--sqlite-db", str(missing / "control.db"))
        self.assertEqual(code, 1)

    def test_clean_workspace_bundle_and_sqlite_exit_zero(self):
        ws = self.root / "ws"
        bundle = self.root / "bundle"
        ws.mkdir()
        bundle.mkdir()
        (ws / "clean.db.json").write_text(
            json.dumps({
                "name": "reader",
                "provider": "PostgreSQL",
                "passwordEnv": "PC_SOURCE_PASSWORD",
                "password": "",
            }),
            encoding="utf-8",
        )
        (ws / "clean.flow.json").write_text(
            json.dumps({"version": 2, "name": "Clean", "steps": [], "links": []}),
            encoding="utf-8",
        )
        (ws / ".env.example").write_text(
            "DB_PASSWORD=\nAPI_TOKEN=<replace-me>\nLOG_LEVEL=info\n",
            encoding="utf-8",
        )
        (bundle / "project.flow.json").write_text("{}", encoding="utf-8")
        (bundle / "release.json").write_text("{}", encoding="utf-8")

        db_path = self.root / "control.db"
        ledger = self._create_sqlite(db_path)
        ledger.allow("cert-worker", ("demo", "qa", "default"), "cert", b"leaf-cert")
        with ledger.transaction() as (db, _now):
            db.execute(
                """INSERT INTO agents(agent,tenant,environment,pool,auth,fingerprint,enabled)
                   VALUES('old-tok','demo','qa','default','token','deadbeef',0)"""
            )
            db.execute(
                """INSERT INTO schedules(schedule_id,tenant,environment,pool,digest,binding,os,
                   first_due,next_due,every_seconds,enabled)
                   VALUES('paused-s','demo','qa','default',?,'v1','any',1000,1000,60,0)""",
                ("a" * 64,),
            )
            db.execute(
                """INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,state)
                   VALUES('finished-r','demo','qa','default',?,'v1','any',1000,'done')""",
                ("a" * 64,),
            )
            db.execute(
                """INSERT INTO system_secrets(secret_key,secret_value,updated_by,updated_at)
                   VALUES('log_sink_password','','admin',1000)"""
            )

        for extra in ((), ("--json",)):
            code, out, err = self._run(
                "--workspace", str(ws),
                "--bundle-dir", str(bundle),
                "--sqlite-db", str(db_path),
                *extra,
            )
            self.assertEqual(code, 0, msg=out + err)
            self.assertEqual(err, "")
            if "--json" in extra:
                data = json.loads(out)
                self.assertTrue(data["clean"])
                self.assertEqual(data["finding_count"], 0)
            else:
                self.assertIn("CLEAN: 0 findings", out)

    def test_detects_all_finding_classes_without_leaking_sentinels(self):
        s_dpapi = "SENTINEL_DPAPI_AQAAANCMnd8BFdERjHoAwE"
        s_plain = "SENTINEL_PLAIN_PW_9f8e7d6c5b"
        s_conn_plain = "SENTINEL_CONN_PW_1a2b3c4d5e"
        s_pem = "SENTINEL_PEM_KEY_BODY_MIIEvQIBADAN"
        s_pcu = "pcu_" + "ab12cd34" * 8
        s_bearer = "SENTINEL_BEARER_TOKEN_XYZ_9876543210"
        s_env = "SENTINEL_ENV_SECRET_445566"
        s_pg = "SENTINEL_PG_URI_PASS_7788"
        s_mysql = "SENTINEL_MYSQL_PASS_3344"
        s_sqlsrv = "SENTINEL_SQLSRV_PASS_5566"
        s_kv = "SENTINEL_KV_PWD_1122"
        s_tokfile = "SENTINEL_TOKEN_FILE_CONTENT_9900"
        s_dbsec = "SENTINEL_SYSTEM_SECRET_SINK_PW"
        s_malformed = "SENTINEL_MALFORMED_DB_PW_6677"

        sentinels = [
            s_dpapi, s_plain, s_conn_plain, s_pem, s_pcu, s_bearer,
            s_env, s_pg, s_mysql, s_sqlsrv, s_kv, s_tokfile, s_dbsec, s_malformed,
        ]

        ws = self.root / "ws"
        bundle = self.root / "release-bundle"
        ws.mkdir()
        bundle.mkdir()

        # DPAPI + plaintext in *.db.json
        (ws / "legacy.db.json").write_text(
            json.dumps({
                "name": "legacy",
                "protectedPassword": s_dpapi,
                "plainPassword": s_plain,
            }),
            encoding="utf-8",
        )
        # Malformed *.db.json fallback regex path
        (ws / "broken.db.json").write_text(
            f'{{"name":"broken", "password": "{s_malformed}",',
            encoding="utf-8",
        )
        # Bundled connections.json inside bundle dir
        (bundle / "connections.json").write_text(
            json.dumps({"db": {"password": s_conn_plain}}),
            encoding="utf-8",
        )
        # PEM private key header
        (ws / "server.key").write_text(
            f"-----BEGIN RSA PRIVATE KEY-----\n{s_pem}\n-----END RSA PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        # pcu_ user token and Bearer token
        (ws / "notes.txt").write_text(
            f"token={s_pcu}\nAuthorization: Bearer {s_bearer}\n",
            encoding="utf-8",
        )
        # *.token file
        (ws / "operator.token").write_text(s_tokfile, encoding="utf-8")
        # .env with secret-looking key
        (ws / ".env").write_text(
            f"PGPASSWORD={s_env}\nAPP_MODE=prod\n",
            encoding="utf-8",
        )
        # Embedded credentials in *.flow.json and *.ctx.txt
        (ws / "job.flow.json").write_text(
            json.dumps({
                "url": f"postgresql://app:{s_pg}@db.internal:5432/sales",
                "other": f"sqlserver://db.internal:1433;database=sales;password={s_sqlsrv}",
            }),
            encoding="utf-8",
        )
        (ws / "prod.ctx.txt").write_text(
            f"mysql_url=mysql://root:{s_mysql}@mysql.internal/app\n"
            f"odbc_str=Driver={{ODBC}};PWD={{{s_kv}}};\n",
            encoding="utf-8",
        )

        # SQLite control.db with all dirty conditions
        db_path = self.root / "control.db"
        ledger = self._create_sqlite(db_path)
        with ledger.transaction() as (db, _now):
            db.execute(
                """INSERT INTO agents(agent,tenant,environment,pool,auth,fingerprint,enabled)
                   VALUES('tok-1','demo','qa','default','token','fp-tok-1',1)"""
            )
            db.execute(
                """INSERT INTO schedules(schedule_id,tenant,environment,pool,digest,binding,os,
                   first_due,next_due,every_seconds,enabled)
                   VALUES('sched-1','demo','qa','default',?,'v1','any',1000,1000,60,1)""",
                ("b" * 64,),
            )
            db.execute(
                """INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,state,expires)
                   VALUES('run-r','demo','qa','default',?,'v1','any',1000,'running',1060)""",
                ("b" * 64,),
            )
            db.execute(
                """INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,state)
                   VALUES('run-c','demo','qa','default',?,'v1','any',1000,'committing')""",
                ("b" * 64,),
            )
            db.execute(
                """INSERT INTO system_secrets(secret_key,secret_value,updated_by,updated_at)
                   VALUES('log_sink_password',?,'admin',1000)""",
                (s_dbsec,),
            )
            db.execute(
                """INSERT INTO artifacts(digest,runtime,has_connections,created_at)
                   VALUES(?,'csv-v1',1,1000)""",
                ("b" * 64,),
            )

        before_bytes = db_path.read_bytes()

        # JSON mode
        code, out_json, err_json = self._run(
            "--workspace", str(ws),
            "--bundle-dir", str(bundle),
            "--sqlite-db", str(db_path),
            "--json",
        )
        self.assertEqual(code, 2, msg=out_json + err_json)
        self._assert_no_secrets(out_json + err_json, sentinels)
        payload = json.loads(out_json)
        self.assertFalse(payload["clean"])
        categories = {f["category"] for f in payload["findings"]}
        expected = {
            "dpapi_protected_password",
            "plaintext_password",
            "bundled_connections",
            "private_key_material",
            "user_token",
            "bearer_token",
            "token_file",
            "env_secret",
            "embedded_credential",
            "sqlite_token_agent",
            "sqlite_enabled_schedule",
            "sqlite_active_run",
            "sqlite_stored_secret",
            "sqlite_bundled_connections",
        }
        self.assertTrue(expected.issubset(categories), f"missing categories: {expected - categories}")
        fields = {f["field"] for f in payload["findings"]}
        self.assertIn("runs.state=running", fields)
        self.assertIn("runs.state=committing", fields)
        self.assertIn("system_secrets.secret_value", fields)
        self.assertIn("kv_password", fields)
        self.assertIn("uri_credentials", fields)
        self.assertIn("PGPASSWORD", fields)
        self.assertNotIn("APP_MODE", fields)
        # Ensure every finding exposes only allowed metadata keys.
        for item in payload["findings"]:
            self.assertTrue(set(item.keys()).issubset({"severity", "category", "path", "field", "count"}))
            self.assertIn(item["severity"], ("high", "medium", "low"))

        # Text mode
        code, out_text, err_text = self._run(
            "--workspace", str(ws),
            "--bundle-dir", str(bundle),
            "--sqlite-db", str(db_path),
        )
        self.assertEqual(code, 2)
        self._assert_no_secrets(out_text + err_text, sentinels)
        self.assertIn("FINDINGS:", out_text)

        # SQLite database was never modified
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_skips_symlinks_and_rejects_symlink_root(self):
        outside = self.root / "outside.token"
        secret = "SENTINEL_SYMLINK_TARGET_SECRET"
        outside.write_text(secret, encoding="utf-8")
        ws = self.root / "ws"
        ws.mkdir()
        link = ws / "linked.token"
        try:
            os.symlink(outside, link)
        except OSError:
            # Windows without Developer Mode / elevation blocks os.symlink;
            # exercise symlink/reparse rejection via lstat stub as well.
            link.write_text(secret, encoding="utf-8")
            real_lstat = Path.lstat

            def fake_lstat(path_self, *args, **kwargs):
                res = real_lstat(path_self, *args, **kwargs)
                if path_self.name == "linked.token":
                    return os.stat_result((
                        stat.S_IFLNK | 0o777, res.st_ino, res.st_dev, res.st_nlink,
                        res.st_uid, res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime,
                    ))
                return res

            with patch.object(Path, "lstat", fake_lstat):
                code, out, err = self._run("--workspace", str(ws), "--json")
                self.assertEqual(code, 0, msg=out + err)
                self._assert_no_secrets(out + err, [secret])
                self.assertEqual(json.loads(out)["skipped_symlinks"], 1)

                code, _out, err = self._run("--workspace", str(link))
                self.assertEqual(code, 1)
                self.assertIn("symlink_not_allowed", err)
            return

        code, out, err = self._run("--workspace", str(ws), "--json")
        self.assertEqual(code, 0, msg=out + err)
        self._assert_no_secrets(out + err, [secret])
        payload = json.loads(out)
        self.assertEqual(payload["skipped_symlinks"], 1)

        code, _out, err = self._run("--workspace", str(link))
        self.assertEqual(code, 1)
        self.assertIn("symlink_not_allowed", err)

    def test_corrupt_sqlite_returns_error(self):
        bad = self.root / "corrupt.db"
        bad.write_bytes(b"not a sqlite database")
        code, _out, err = self._run("--sqlite-db", str(bad))
        self.assertEqual(code, 1)
        self.assertIn("sqlite_read_failed", err)


if __name__ == "__main__":
    unittest.main()
