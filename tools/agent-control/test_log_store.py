"""Unit tests for multi-database logging engine (log_store.py)."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

import log_store


class LogStoreValidationTests(unittest.TestCase):
    def test_production_cannot_inherit_an_external_sink_from_a_backup(self):
        with mock.patch.dict(os.environ, PIPECRAFT_PRODUCTION="1"):
            cfg, password, _ = log_store._read_config_from_db(None)
            self.assertTrue(cfg["enabled"] and log_store.uses_builtin_ledger(cfg))
            self.assertEqual(password, "")

    def test_validate_default_sqlite_and_custom_sqlite(self):
        cfg, pw_op = log_store.validate_log_config({})
        self.assertEqual(cfg["backend"], "sqlite")
        self.assertTrue(cfg["enabled"])
        self.assertTrue(cfg["log_everything"])
        self.assertEqual(cfg["table"], "activity_logs")
        self.assertEqual(pw_op, ("keep", None))

        cfg2, _ = log_store.validate_log_config({
            "backend": "sqlite",
            "sqlite_path": "logs/audit.sqlite3",
            "table": "custom_logs",
            "retention_days": 30,
        })
        self.assertEqual(cfg2["sqlite_path"], "logs/audit.sqlite3")
        self.assertEqual(cfg2["table"], "custom_logs")
        self.assertEqual(cfg2["retention_days"], 30)

    def test_reject_invalid_sqlite_paths_and_identifiers(self):
        bad_paths = [
            "../escape.db",
            "file:test.db?mode=rw",
            "test.db?cache=shared",
            "CON.db",
            "logs/bad.txt",
            "logs/bad\x00.db",
        ]
        for path in bad_paths:
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    log_store.validate_log_config({"backend": "sqlite", "sqlite_path": path})

        for bad_tbl in ("activity-logs", "123bad", "logs; DROP TABLE x", "a" * 64):
            with self.subTest(table=bad_tbl):
                with self.assertRaises(ValueError):
                    log_store.validate_log_config({"backend": "sqlite", "table": bad_tbl})

    def test_validate_external_backends_and_password_actions(self):
        # Missing host/database rejected for external backends.
        with self.assertRaises(ValueError):
            log_store.validate_log_config({"backend": "postgresql"})
        with self.assertRaises(ValueError):
            log_store.validate_log_config({"backend": "mysql", "host": "db.internal"})

        cfg, pw_op = log_store.validate_log_config({
            "backend": "postgresql",
            "host": "db.internal",
            "port": 5432,
            "database": "logs",
            "schema": "audit",
            "table": "events_log",
            "username": "writer",
            "password": "my-secret-password",
            "ssl_mode": "require",
            "connect_timeout": 10,
        })
        self.assertEqual(cfg["backend"], "postgresql")
        self.assertEqual(cfg["schema"], "audit")
        self.assertEqual(pw_op, ("set", "my-secret-password"))

        cfg_my, pw_op_my = log_store.validate_log_config({
            "backend": "mysql",
            "host": "mysql.internal",
            "port": 3306,
            "database": "logs",
            "schema": "ignored_schema",
            "clear_password": True,
        })
        self.assertEqual(cfg_my["schema"], "")
        self.assertEqual(pw_op_my, ("clear", None))

        # Cannot set password and clear_password at the same time.
        with self.assertRaises(ValueError):
            log_store.validate_log_config({
                "backend": "sqlserver",
                "host": "sql.internal",
                "database": "logs",
                "password": "abc",
                "clear_password": True,
            })

        # Invalid password_env and port types (booleans rejected).
        with self.assertRaises(ValueError):
            log_store.validate_log_config({"backend": "postgresql", "host": "h", "database": "d", "password_env": "1BAD-ENV"})
        with self.assertRaises(ValueError):
            log_store.validate_log_config({"backend": "postgresql", "host": "h", "database": "d", "port": True})
        with self.assertRaises(ValueError):
            log_store.validate_log_config({"backend": "sqlserver", "host": "h", "database": "d", "odbc_driver": "Bad;Driver"})


class LogStoreSanitizationAndHostTests(unittest.TestCase):
    def test_sanitize_text_and_details_redact_secrets(self):
        secret = "SuperUltraSecretPass!"
        raw = f"connect failed password={secret}; token=abc123; Bearer xyz.jwt.tok; pcu_{'a' * 32}"
        clean = log_store.sanitize_text(raw, secrets_to_scrub=(secret,))
        self.assertNotIn(secret, clean)
        self.assertNotIn("abc123", clean)
        self.assertNotIn("xyz.jwt.tok", clean)
        self.assertNotIn("a" * 32, clean)
        self.assertIn("[REDACTED]", clean)

        details = log_store.sanitize_details({
            "user": "alice",
            "password": "p1",
            "plain_password": "p2",
            "protectedPassword": "p3",
            "password_hash": "p4",
            "access_token": "tok",
            "csrf_token": "csrf",
            "authorization": "Bearer secret",
            "cookie": "sid=123",
            "client_cert_pem": "PEM",
            "dsn": "postgres://u:p@h/d",
            "nested": {"secret": "s1", "note": f"oops {secret}"},
        }, secrets_to_scrub=(secret,))
        parsed = json.loads(details)
        self.assertEqual(parsed["user"], "alice")
        for key in (
            "password", "plain_password", "protectedPassword", "password_hash",
            "access_token", "csrf_token", "authorization", "cookie", "client_cert_pem", "dsn",
        ):
            self.assertEqual(parsed[key], "[REDACTED]", key)
        self.assertEqual(parsed["nested"]["secret"], "[REDACTED]")
        self.assertNotIn(secret, parsed["nested"]["note"])

    def test_resolve_connect_host_respects_pipecraft_localhost_host(self):
        with mock.patch.dict(os.environ, {"PIPECRAFT_LOCALHOST_HOST": "host.docker.internal"}, clear=False):
            self.assertEqual(log_store.resolve_connect_host("localhost"), "host.docker.internal")
            self.assertEqual(log_store.resolve_connect_host("127.0.0.1"), "host.docker.internal")
            self.assertEqual(log_store.resolve_connect_host("db.corp.local"), "db.corp.local")
        with mock.patch.dict(os.environ, {"PIPECRAFT_LOCALHOST_HOST": ""}, clear=False):
            self.assertEqual(log_store.resolve_connect_host("localhost"), "localhost")


class LogStoreDialectMockTests(unittest.TestCase):
    def _make_fake_conn(self, fetchone_values=None, fetchall_rows=None):
        executed = []

        class FakeCursor:
            description = [(c,) for c in log_store.SELECT_COLUMNS]

            def __init__(self):
                self.rowcount = 1

            def execute(self, sql, params=()):
                executed.append((sql, params))

            def executemany(self, sql, rows):
                executed.append((sql, list(rows)))

            def fetchone(self):
                if fetchone_values:
                    return fetchone_values.pop(0)
                return None

            def fetchall(self):
                return list(fetchall_rows or [])

            def close(self):
                pass

        class FakeConn:
            def __init__(self):
                self.autocommit = True
                self.committed = False
                self.closed = False

            def cursor(self):
                return FakeCursor()

            def commit(self):
                self.committed = True

            def close(self):
                self.closed = True

        return FakeConn(), executed

    def test_postgresql_psycopg_and_psycopg2_adapters(self):
        cfg, _ = log_store.validate_log_config({
            "backend": "postgresql",
            "host": "pg.internal",
            "port": 5432,
            "database": "logsdb",
            "schema": "audit",
            "table": "sys_logs",
            "username": "u",
        })
        fake_conn, executed = self._make_fake_conn(
            fetchone_values=[(True,), ("PostgreSQL 16.4",), (1,)],
            fetchall_rows=[tuple(range(len(log_store.SELECT_COLUMNS)))],
        )
        fake_pg = types.SimpleNamespace(connect=mock.Mock(return_value=fake_conn))
        with mock.patch.dict(sys.modules, {"psycopg": fake_pg}):
            res = log_store.test_connection(cfg, "pw", create_table=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res["driver"], "psycopg")
            self.assertTrue(res["table_exists"])
            self.assertIn("PostgreSQL 16.4", res["server_version"])
            self.assertTrue(fake_conn.committed)
            self.assertTrue(any('CREATE TABLE IF NOT EXISTS "audit"."sys_logs"' in sql for sql, _ in executed))

        # Test psycopg2 fallback when psycopg v3 is absent.
        fake_conn2, _ = self._make_fake_conn(fetchone_values=[None, ("PostgreSQL 15.8",)])
        fake_pg2 = types.SimpleNamespace(connect=mock.Mock(return_value=fake_conn2))
        with mock.patch.dict(sys.modules, {"psycopg": None, "psycopg2": fake_pg2}):
            res2 = log_store.test_connection(cfg, "pw", create_table=False)
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["driver"], "psycopg2")
            self.assertFalse(res2["table_exists"])

    def test_mysql_and_sqlserver_ddl_and_queries(self):
        my_cfg, _ = log_store.validate_log_config({
            "backend": "mysql",
            "host": "my.internal",
            "database": "logsdb",
            "table": "my_logs",
            "username": "u",
        })
        my_conn, my_exec = self._make_fake_conn(fetchone_values=[None] * 6)
        log_store.ensure_schema(my_conn, "mysql", my_cfg)
        self.assertTrue(any("CREATE TABLE IF NOT EXISTS `my_logs`" in sql for sql, _ in my_exec))
        self.assertTrue(any("CREATE INDEX `ix_my_logs_at`" in sql for sql, _ in my_exec))
        total_my, rows_my = log_store.query_entries(
            self._make_fake_conn(fetchone_values=[(0,)], fetchall_rows=[])[0], "mysql", my_cfg, {"level": "error"}
        )
        self.assertEqual((total_my, rows_my), (0, []))

        ms_cfg, _ = log_store.validate_log_config({
            "backend": "sqlserver",
            "host": "ms.internal",
            "database": "logsdb",
            "schema": "dbo",
            "table": "ms_logs",
            "username": "u",
        })
        ms_conn, ms_exec = self._make_fake_conn()
        log_store.ensure_schema(ms_conn, "sqlserver", ms_cfg)
        self.assertTrue(any("OBJECT_ID(N'dbo.ms_logs', N'U') IS NULL" in sql for sql, _ in ms_exec))
        log_store.insert_entries(ms_conn, "sqlserver", ms_cfg, [log_store.normalize_entry({"action": "done", "level": "info"})])
        self.assertTrue(any("INSERT INTO [dbo].[ms_logs]" in sql for sql, _ in ms_exec))
        q_conn, q_exec = self._make_fake_conn(fetchone_values=[(1,)], fetchall_rows=[tuple([1] * len(log_store.SELECT_COLUMNS))])
        total_ms, rows_ms = log_store.query_entries(q_conn, "sqlserver", ms_cfg, {"search": "done", "limit": 10, "offset": 5})
        self.assertEqual(total_ms, 1)
        self.assertEqual(len(rows_ms), 1)
        self.assertTrue(any("OFFSET ? ROWS FETCH NEXT ? ROWS ONLY" in sql for sql, _ in q_exec))

        # Test pyodbc connection string escaping for '}' in password.
        captured_conn_str = {}

        def fake_pyodbc_connect(conn_str, **kwargs):
            captured_conn_str["str"] = conn_str
            return self._make_fake_conn(fetchone_values=[(True,), ("Microsoft SQL Server 2022",)])[0]

        fake_pyodbc = types.SimpleNamespace(connect=fake_pyodbc_connect)
        with mock.patch.dict(sys.modules, {"pyodbc": fake_pyodbc}):
            res = log_store.test_connection(ms_cfg, "pa}ss")
            self.assertTrue(res["ok"])
            self.assertIn("PWD={pa}}ss}", captured_conn_str["str"])
            self.assertIn("Encrypt=yes", captured_conn_str["str"])


class LogStoreCustomSqliteRoundTripTests(unittest.TestCase):
    def test_custom_sqlite_test_write_query_migrate_and_purge(self):
        import control
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger_db = root / "control.db"
            ledger = control.Ledger(ledger_db)
            with ledger.transaction(create=True) as (db, now):
                # Seed a legacy event row NOT in activity_logs and a normal event row.
                db.execute(
                    "INSERT INTO events(at,action,run_id,agent,attempt,schedule_id) VALUES (?,?,?,?,?,?)",
                    (int(now) - 100 * 86400, "allowed", None, "legacy-node", None, None),
                )
                control.event(db, now, "job_registered", resource="orders", message="Registered orders job")

            custom_db = root / "logs" / "custom_activity.db"
            cfg, _ = log_store.validate_log_config({
                "backend": "sqlite",
                "sqlite_path": str(custom_db),
                "table": "custom_logs",
            })
            # Test before creating table
            test_res = log_store.test_connection(cfg, "", ledger_path=ledger_db, create_table=False)
            self.assertTrue(test_res["ok"])
            self.assertFalse(test_res["table_exists"])

            # Migrate once and confirm both legacy event and activity_log copied.
            mig1 = ledger.log_sink.migrate_local_logs(cfg, "")
            self.assertEqual(mig1["migrated"], 2)
            self.assertEqual(mig1["skipped"], 0)
            self.assertEqual(mig1["total_target"], 2)

            # Re-migrate is idempotent.
            mig2 = ledger.log_sink.migrate_local_logs(cfg, "")
            self.assertEqual(mig2["migrated"], 0)
            self.assertEqual(mig2["skipped"], 2)
            self.assertEqual(mig2["total_target"], 2)

            # Point config to custom SQLite file and write/query/purge.
            with ledger.transaction() as (db, now):
                db.execute(
                    "INSERT INTO system_settings(setting_key,version,value_json,updated_by,updated_at) VALUES (?,?,?,?,?)",
                    (log_store.SETTING_KEY, 1, json.dumps(cfg), "operator", int(now)),
                )
            ledger.log_sink.invalidate_cache()
            ledger.log_sink.record(level="error", category="run", action="failed", run_id="r1", message="boom secret=abc")

            res = ledger.log_sink.query_logs({"level": "error", "search": "boom"})
            self.assertEqual(res["total"], 1)
            self.assertEqual(res["logs"][0]["run_id"], "r1")
            self.assertNotIn("abc", res["logs"][0]["message"])

            # Verify purge removes the 100-day-old legacy row only.
            purged = ledger.log_sink.purge_logs(retention_days=30)
            self.assertEqual(purged["deleted"], 1)
            after = ledger.log_sink.query_logs({})
            self.assertEqual(after["total"], 2)

            # Verify custom SQLite file actually contains the table.
            with closing(sqlite3.connect(custom_db)) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertIn("custom_logs", tables)
            # Cleanly release pooled connection before temp dir cleanup on Windows.
            ledger.log_sink.invalidate_cache()


if __name__ == "__main__":
    unittest.main()
