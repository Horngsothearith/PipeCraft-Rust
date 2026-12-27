"""Control API and recovery tests. Only temporary files and loopback sockets are used."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPSConnection
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

import control


SECRET = b"example-random-token-for-tests-only"
DIGEST = "f" * 64
SCOPE = ("demo", "qa", "default")
REGISTER = dict(tenant="demo", environment="qa", pool="default", os="windows",
                volume="1" * 32, arch="x86_64", runtime="csv-v1", binding="v1")
OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "control.db"
        self.now = 1234.5
        self.db = self.restart()
        self.cli = control.parser()
        self.db.allow("node", SCOPE, "token", SECRET)

    def restart(self):
        return control.Ledger(self.path, lease=15, attempts=2, clock=lambda: self.now)

    def admin(self, *args):
        return self.db.admin(self.cli.parse_args(["--db", str(self.path), *args]))

    def enqueue(self, name="job", *options):
        return self.admin("enqueue", "--run-id", name, "--digest", DIGEST, *options)

    def api(self, path, body=None, *, agent="node", credential=SECRET, method="POST"):
        return self.db.request(agent, "token", credential, method, path, {} if body is None else body)

    def register(self):
        self.assertEqual(self.api("/agents/register", REGISTER), {})

    def register_linux(self):
        self.db.allow("second", SCOPE, "token", SECRET + b"2")
        self.api("/agents/register", dict(REGISTER, volume="2" * 32, os="linux"),
                 agent="second", credential=SECRET + b"2")

    def second(self, path, *args, **kwargs):
        return self.api(path, *args, **kwargs, agent="second", credential=SECRET + b"2")

    def _push_db_artifact(self):
        import hashlib
        project = json.dumps({"version": 2, "name": "DbSync", "steps": [], "links": []}).encode("utf-8")
        digest = hashlib.sha256(project).hexdigest()
        release = json.dumps({
            "record": {"runtime": "db-v1", "digest": digest, "inputs": [], "db_bindings": ["src"], "output": "db:dst/t"},
            "signature": "00" * 64,
        }).encode("utf-8")
        approval = json.dumps({
            "record": {"digest": digest, "scope": {"tenant": "demo", "environment": "qa", "pool": "default", "binding": "v1"}},
            "signature": "11" * 64,
        }).encode("utf-8")
        with self.db.transaction() as (db, now):
            control.validate_and_store_artifact(db, self.path, now, project, release, approval, name="DbSync")
        return digest, project, release, approval

    def launch(self):
        self.register()
        self.enqueue()
        self.assertEqual(self.api("/runs/claim"), dict(run_id="job", attempt=1, digest=DIGEST,
                                                       binding="v1", runtime="csv-v1", lease_seconds=15))


class LedgerTests(Fixture):
    def test_binding_routes_work_and_stays_pinned_through_expiry(self):
        self.register()
        self.enqueue("revision2", "--binding", "v2")
        self.assertIsNone(self.api("/runs/claim"))
        run = self.admin("show", "--run-id", "revision2")
        self.assertEqual((run["state"], run["attempt"], run["owner"]), ("queued", 0, None))
        changed = dict(REGISTER, binding="v2")
        self.api("/agents/register", changed)
        self.assertEqual(self.admin("agents")[0]["binding"], "v2")
        self.assertEqual(self.api("/runs/claim")["run_id"], "revision2")
        self.now += 16
        self.db.tick()
        with self.assertRaisesRegex(control.Error, "binding_in_use"):
            self.api("/agents/register", REGISTER)
        self.api("/agents/register", changed)
        self.assertEqual(self.api("/runs/claim")["attempt"], 2)
        self.api("/runs/revision2/permit", {"attempt": 2})
        with self.assertRaisesRegex(control.Error, "binding_in_use"):
            self.api("/agents/register", REGISTER)
        self.api("/runs/revision2/finish", {"attempt": 2, "state": "done"})
        self.register()

    def test_identity_registration_and_scope(self):
        with self.assertRaisesRegex(control.Error, "register_first"):
            self.api("/runs/claim")
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.api("/agents/register", dict(REGISTER, pool="other"))
        with self.assertRaisesRegex(control.Error, "unsupported"):
            self.api("/agents/register", dict(REGISTER, arch="arm64"))
        self.register()
        self.register()
        with self.assertRaisesRegex(control.Error, "host_mismatch"):
            self.api("/agents/register", dict(REGISTER, os="linux"))
        with self.assertRaisesRegex(control.Error, "host_mismatch"):
            self.api("/agents/register", dict(REGISTER, volume="2" * 32))
        with self.assertRaisesRegex(control.Error, "identity_in_use"):
            self.db.allow("other", SCOPE, "token", SECRET)
        with self.assertRaisesRegex(control.Error, "identity_in_use"):
            self.db.allow("other", SCOPE, "token", SECRET + b"x", REGISTER["volume"])
        with self.assertRaisesRegex(control.Error, "scope_conflict"):
            self.db.allow("node", ("demo", "prod", "default"), "token", SECRET)
        for key in ("tenant", "environment", "pool"):
            self.enqueue("other_" + key, "--" + key, "unrelated")
        self.enqueue("linux_job", "--os", "linux")
        self.assertIsNone(self.api("/runs/claim"))
        self.register_linux()
        self.assertEqual(self.second("/runs/claim")["run_id"], "linux_job")
        with self.assertRaisesRegex(control.Error, "not_found"):
            self.api("/runs/linux_job", method="GET")
        with self.assertRaisesRegex(control.Error, "not_found"):
            self.api("/runs/linux_job/permit", {"attempt": 1})

    def test_each_request_checks_revocation_and_rotation(self):
        self.launch()
        self.admin("revoke", "--agent", "node")
        for endpoint in ("renew", "permit"):
            with self.assertRaisesRegex(control.Error, "forbidden"):
                self.api("/runs/job/" + endpoint, {"attempt": 1})
        rotated = SECRET + b"x"
        self.db.allow("node", SCOPE, "token", rotated)
        with self.assertRaisesRegex(control.Error, "forbidden"):
            self.api("/runs/job/renew", {"attempt": 1})
        with self.assertRaisesRegex(control.Error, "register_first"):
            self.api("/runs/job/renew", {"attempt": 1}, credential=rotated)
        with self.assertRaisesRegex(control.Error, "host_mismatch"):
            self.api("/agents/register", dict(REGISTER, volume="2" * 32), credential=rotated)
        self.api("/agents/register", REGISTER, credential=rotated)
        self.api("/runs/job/renew", {"attempt": 1}, credential=rotated)
        self.assertNotIn("fingerprint", self.admin("agents")[0])

    def test_expiration_retry_pins_owner_and_limits_attempts(self):
        self.launch()
        self.register_linux()
        self.now += 3.25
        self.api("/runs/job/renew", {"attempt": 1})
        self.now += 12
        self.assertIsNone(self.api("/runs/claim"))
        self.now += 3  # Renewal expires exactly now.
        for endpoint in ("renew", "permit"):
            with self.assertRaisesRegex(control.Error, "lease_lost"):
                self.api("/runs/job/" + endpoint, {"attempt": 1})
        self.assertIsNone(self.second("/runs/claim"))
        self.assertEqual(self.api("/runs/job", method="GET"), {"state": "queued", "attempt": 1})
        self.assertEqual(self.api("/runs/claim")["attempt"], 2)
        for endpoint in ("renew", "permit", "finish"):
            with self.assertRaisesRegex(control.Error, "stale_attempt"):
                self.api("/runs/job/" + endpoint, {"attempt": 1})
        self.now += 16
        self.db = self.restart()
        self.assertIsNone(self.api("/runs/claim"))
        self.assertEqual(self.api("/runs/job", method="GET"), {"state": "failed", "attempt": 2})
        self.assertEqual(self.admin("show", "--run-id", "job")["code"], "lease_expired")

    def test_restart_after_permit_and_finish(self):
        self.launch()
        self.enqueue("next")
        success = {"attempt": 1, "state": "done"}
        with self.assertRaisesRegex(control.Error, "permit_required"):
            self.api("/runs/job/finish", success)
        self.api("/runs/job/permit", {"attempt": 1})
        self.db = self.restart()
        self.now += 3600
        self.assertIsNone(self.api("/runs/claim"))
        self.assertEqual(self.admin("cancel", "--run-id", "job")["state"], "committing")
        self.assertEqual(self.api("/runs/job/permit", {"attempt": 1}), {"state": "committing"})
        self.assertEqual(self.api("/runs/job", method="GET"), {"state": "committing", "attempt": 1})
        with self.assertRaisesRegex(control.Error, "invalid_transition"):
            self.api("/runs/job/finish", {"attempt": 1, "state": "failed", "code": "timeout"})
        for _ in range(2):
            self.assertEqual(self.api("/runs/job/finish", success), {"state": "done"})
            self.db = self.restart()
        self.assertEqual(self.api("/runs/claim")["run_id"], "next")
        history = [row["action"] for row in self.admin("events") if row["run_id"] == "job"]
        self.assertEqual(history, ["done", "committing", "claimed", "enqueued"])

    def test_cancel_blocks_permit_and_failure_cannot_be_rewritten(self):
        self.launch()
        self.assertEqual(self.admin("cancel", "--run-id", "job")["state"], "cancelled")
        with self.assertRaisesRegex(control.Error, "lease_lost"):
            self.api("/runs/job/permit", {"attempt": 1})
        self.enqueue("next")
        self.api("/runs/claim")
        failure = {"attempt": 1, "state": "failed", "code": "invalid_release"}
        for _ in range(2):
            self.assertEqual(self.api("/runs/next/finish", failure), {"state": "failed"})
        with self.assertRaisesRegex(control.Error, "invalid_transition"):
            self.api("/runs/next/finish", dict(failure, code="timeout"))
        with self.assertRaisesRegex(control.Error, "invalid_request"):
            self.api("/runs/next/finish", dict(failure, code="sensitive text"))

    def test_failure_error_message_sanitization_and_lifecycle(self):
        self.register()
        # Message stored on failure, redacted, and preserved across idempotent retries.
        self.enqueue("err_msg")
        self.api("/runs/claim")
        raw_msg = (
            "[unixODBC]Can't open lib 'PostgreSQL Unicode(x64)' : "
            "Pwd=supersecret; Password={a;b}; secret=s1; token=t1; Bearer abc.def"
        )
        self.assertEqual(
            self.api(
                "/runs/err_msg/finish",
                {"attempt": 1, "state": "failed", "code": "validation_error", "message": raw_msg},
            ),
            {"state": "failed"},
        )
        expected = (
            "[unixODBC]Can't open lib 'PostgreSQL Unicode(x64)' : "
            "Pwd=[REDACTED]; Password=[REDACTED]; secret=[REDACTED]; token=[REDACTED]; Bearer [REDACTED]"
        )
        self.assertEqual(self.admin("show", "--run-id", "err_msg")["error_message"], expected)
        # Idempotent retry does not overwrite the original error_message.
        self.assertEqual(
            self.api(
                "/runs/err_msg/finish",
                {"attempt": 1, "state": "failed", "code": "validation_error", "message": "different"},
            ),
            {"state": "failed"},
        )
        self.assertEqual(self.admin("show", "--run-id", "err_msg")["error_message"], expected)

        # Omitting message keeps error_message as None.
        self.enqueue("err_none")
        self.api("/runs/claim")
        self.assertEqual(
            self.api("/runs/err_none/finish", {"attempt": 1, "state": "failed", "code": "validation_error"}),
            {"state": "failed"},
        )
        self.assertIsNone(self.admin("show", "--run-id", "err_none")["error_message"])

        # Long message is truncated to <= 1024 chars with ellipsis.
        self.enqueue("err_long")
        self.api("/runs/claim")
        self.api(
            "/runs/err_long/finish",
            {"attempt": 1, "state": "failed", "code": "runner_error", "message": "e" * 1500},
        )
        stored = self.admin("show", "--run-id", "err_long")["error_message"]
        self.assertLessEqual(len(stored), 1024)
        self.assertTrue(stored.endswith("..."))

        # Validation rejects invalid message types, NUL, oversized (>2048), and message on done.
        self.enqueue("err_bad")
        self.api("/runs/claim")
        for bad_msg in (123, ["x"], "bad\x00msg", "x" * 2049):
            with self.assertRaisesRegex(control.Error, "invalid_request"):
                self.api(
                    "/runs/err_bad/finish",
                    {"attempt": 1, "state": "failed", "code": "validation_error", "message": bad_msg},
                )
        self.api("/runs/err_bad/permit", {"attempt": 1})
        with self.assertRaisesRegex(control.Error, "invalid_request"):
            self.api(
                "/runs/err_bad/finish",
                {"attempt": 1, "state": "done", "message": "should not be accepted"},
            )
        self.api("/runs/err_bad/finish", {"attempt": 1, "state": "done"})

        # Lease expiry records error_message; re-claim clears it; cancel clears it.
        self.enqueue("err_exp")
        self.api("/runs/claim")
        self.now += 16
        self.db.tick()
        requeued = self.admin("show", "--run-id", "err_exp")
        self.assertEqual((requeued["state"], requeued["code"]), ("queued", "lease_expired"))
        self.assertIn("attempt 1 of 2", requeued["error_message"])
        self.assertEqual(self.api("/runs/claim")["run_id"], "err_exp")
        claimed = self.admin("show", "--run-id", "err_exp")
        self.assertIsNone(claimed["code"])
        self.assertIsNone(claimed["error_message"])
        self.now += 16
        self.db.tick()
        expired_final = self.admin("show", "--run-id", "err_exp")
        self.assertEqual((expired_final["state"], expired_final["code"]), ("failed", "lease_expired"))
        self.assertIn("after 2 of 2", expired_final["error_message"])

        self.enqueue("err_cancel")
        self.api("/runs/claim")
        self.now += 16
        self.db.tick()
        self.assertIsNotNone(self.admin("show", "--run-id", "err_cancel")["error_message"])
        cancelled = self.admin("cancel", "--run-id", "err_cancel")
        self.assertEqual(cancelled["state"], "cancelled")
        self.assertIsNone(cancelled["code"])
        self.assertIsNone(cancelled["error_message"])

    def _strip_v11_agent_metrics(self, schema_sql):
        return schema_sql.replace(
            "    last_dispatched_seq INTEGER NOT NULL DEFAULT 0,\n"
            "    cpu_pct_x10 INTEGER CHECK(cpu_pct_x10 IS NULL OR cpu_pct_x10 BETWEEN 0 AND 1000),\n"
            "    ram_used_mb INTEGER CHECK(ram_used_mb IS NULL OR ram_used_mb >= 0),\n"
            "    ram_total_mb INTEGER CHECK(ram_total_mb IS NULL OR ram_total_mb > 0),\n"
            "    load_1m_x100 INTEGER CHECK(load_1m_x100 IS NULL OR load_1m_x100 >= 0),\n"
            "    cpu_cores INTEGER CHECK(cpu_cores IS NULL OR cpu_cores BETWEEN 1 AND 4096),\n"
            "    metrics_at REAL\n",
            "    last_dispatched_seq INTEGER NOT NULL DEFAULT 0\n",
        )

    def _strip_v12_logging(self, schema_sql):
        return schema_sql.split("CREATE TABLE system_settings (")[0] + "PRAGMA user_version = 11;\n"

    def test_v8_database_migrates_automatically_to_v9(self):
        from contextlib import closing
        import sqlite3
        v8_path = self.root / "legacy_v8.db"
        with closing(sqlite3.connect(v8_path)) as conn:
            v8_schema = self._strip_v11_agent_metrics(control.SCHEMA.split("CREATE TABLE roles (")[0])
            v8_schema = v8_schema.replace("expires REAL, code TEXT, error_message TEXT,", "expires REAL, code TEXT,")
            v8_schema += "PRAGMA user_version = 8;\n"
            conn.executescript(v8_schema)
            conn.commit()
        migrated = control.Ledger(v8_path, lease=15, attempts=2, clock=lambda: self.now)
        migrated.allow("legacy8", SCOPE, "token", SECRET)
        migrated.admin(self.cli.parse_args(["--db", str(v8_path), "enqueue", "--run-id", "r8", "--digest", DIGEST]))
        with closing(sqlite3.connect(v8_path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
            run_cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
            self.assertIn("error_message", run_cols)
            agent_cols = {r[1] for r in conn.execute("PRAGMA table_info(agents)")}
            self.assertTrue(
                {"cpu_pct_x10", "ram_used_mb", "ram_total_mb", "load_1m_x100", "cpu_cores", "metrics_at"}
                .issubset(agent_cols)
            )
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for tbl in ("roles", "users", "user_tokens", "studio_configs", "system_settings", "system_secrets", "activity_logs"):
                self.assertIn(tbl, tables)

    def test_v9_database_migrates_to_v10_with_default_roles(self):
        from contextlib import closing
        import sqlite3
        v9_path = self.root / "legacy_v9.db"
        with closing(sqlite3.connect(v9_path)) as conn:
            v9_schema = self._strip_v11_agent_metrics(control.SCHEMA.split("CREATE TABLE roles (")[0]) + "PRAGMA user_version = 9;\n"
            conn.executescript(v9_schema)
            conn.commit()
        migrated = control.Ledger(v9_path, lease=15, attempts=2, clock=lambda: self.now)
        roles = migrated.admin(self.cli.parse_args(["--db", str(v9_path), "roles"]))
        self.assertEqual({r["role_id"] for r in roles}, {"admin", "operator", "developer", "viewer"})
        with closing(sqlite3.connect(v9_path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
            agent_cols = {r[1] for r in conn.execute("PRAGMA table_info(agents)")}
            self.assertTrue(
                {"cpu_pct_x10", "ram_used_mb", "ram_total_mb", "load_1m_x100", "cpu_cores", "metrics_at"}
                .issubset(agent_cols)
            )
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for tbl in ("system_settings", "system_secrets", "activity_logs"):
                self.assertIn(tbl, tables)

    def test_v10_database_migrates_automatically_to_v11(self):
        from contextlib import closing
        import sqlite3
        v10_path = self.root / "legacy_v10.db"
        with closing(sqlite3.connect(v10_path)) as conn:
            v10_schema = self._strip_v11_agent_metrics(self._strip_v12_logging(control.SCHEMA)).replace("PRAGMA user_version = 11;", "PRAGMA user_version = 10;")
            conn.executescript(v10_schema)
            conn.commit()
        migrated = control.Ledger(v10_path, lease=15, attempts=2, clock=lambda: self.now)
        migrated.allow("legacy10", SCOPE, "token", SECRET)
        with closing(sqlite3.connect(v10_path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
            agent_cols = {r[1] for r in conn.execute("PRAGMA table_info(agents)")}
            self.assertTrue(
                {"cpu_pct_x10", "ram_used_mb", "ram_total_mb", "load_1m_x100", "cpu_cores", "metrics_at"}
                .issubset(agent_cols)
            )
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for tbl in ("system_settings", "system_secrets", "activity_logs"):
                self.assertIn(tbl, tables)

    def test_v11_database_migrates_automatically_to_v12(self):
        from contextlib import closing
        import sqlite3
        v11_path = self.root / "legacy_v11.db"
        with closing(sqlite3.connect(v11_path)) as conn:
            v11_schema = self._strip_v12_logging(control.SCHEMA)
            conn.executescript(v11_schema)
            conn.execute(
                "INSERT INTO roles(role_id,name,description,permissions_json,is_system,created_at,updated_at) VALUES(?,?,?,?,1,0,0)",
                ("admin", "Administrator", "Old admin", json.dumps(["overview:read", "users:manage"])),
            )
            conn.commit()
        migrated = control.Ledger(v11_path, lease=15, attempts=2, clock=lambda: self.now)
        roles = {r["role_id"]: r for r in migrated.admin(self.cli.parse_args(["--db", str(v11_path), "roles"]))}
        self.assertIn("logging:manage", roles["admin"]["permissions"])
        with closing(sqlite3.connect(v11_path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for tbl in ("system_settings", "system_secrets", "activity_logs"):
                self.assertIn(tbl, tables)

    def test_agent_host_metrics_reporting_and_validation(self):
        # Register Windows agent with CPU/RAM/cores (no load_1m_x100).
        win_metrics = {"cpu_pct_x10": 0, "ram_used_mb": 4096, "ram_total_mb": 16384, "cpu_cores": 8}
        self.assertEqual(self.api("/agents/register", dict(REGISTER, metrics=win_metrics)), {})
        agents = {a["agent"]: a for a in self.admin("agents")}
        self.assertEqual(agents["node"]["cpu_pct_x10"], 0)
        self.assertEqual(agents["node"]["ram_used_mb"], 4096)
        self.assertEqual(agents["node"]["ram_total_mb"], 16384)
        self.assertIsNone(agents["node"]["load_1m_x100"])
        self.assertEqual(agents["node"]["cpu_cores"], 8)
        self.assertEqual(agents["node"]["metrics_at"], self.now)

        # Re-registering with unchanged scope still updates telemetry.
        self.now += 5
        self.assertEqual(
            self.api("/agents/register", dict(REGISTER, metrics={"cpu_pct_x10": 345})),
            {},
        )
        agents = {a["agent"]: a for a in self.admin("agents")}
        # COALESCE preserves prior RAM/cores when omitted.
        self.assertEqual(agents["node"]["cpu_pct_x10"], 345)
        self.assertEqual(agents["node"]["ram_used_mb"], 4096)
        self.assertEqual(agents["node"]["ram_total_mb"], 16384)
        self.assertEqual(agents["node"]["cpu_cores"], 8)
        self.assertEqual(agents["node"]["metrics_at"], self.now)

        # Claim and renew piggyback metrics updates.
        self.enqueue("met_job")
        self.now += 3
        claim = self.api("/runs/claim", {"metrics": {"cpu_pct_x10": 512, "ram_used_mb": 6144, "ram_total_mb": 16384}})
        self.assertEqual(claim["run_id"], "met_job")
        agents = {a["agent"]: a for a in self.admin("agents")}
        self.assertEqual((agents["node"]["cpu_pct_x10"], agents["node"]["ram_used_mb"]), (512, 6144))

        self.now += 4
        self.assertEqual(
            self.api(
                "/runs/met_job/renew",
                {"attempt": 1, "metrics": {"cpu_pct_x10": 880, "ram_used_mb": 10240, "ram_total_mb": 16384, "load_1m_x100": 175}},
            ),
            {"state": "running"},
        )
        agents = {a["agent"]: a for a in self.admin("agents")}
        self.assertEqual(
            (agents["node"]["cpu_pct_x10"], agents["node"]["ram_used_mb"], agents["node"]["load_1m_x100"]),
            (880, 10240, 175),
        )

        # permit must remain strict and reject metrics.
        with self.assertRaisesRegex(control.Error, "invalid_request"):
            self.api("/runs/met_job/permit", {"attempt": 1, "metrics": {"cpu_pct_x10": 100}})

        # Strict validation rejects bad metrics payloads.
        bad_payloads = [
            {},
            None,
            {"extra": 1},
            {"cpu_pct_x10": True},
            {"cpu_pct_x10": -1},
            {"cpu_pct_x10": 1001},
            {"ram_used_mb": 1024},
            {"ram_total_mb": 4096},
            {"ram_used_mb": 4097, "ram_total_mb": 4096},
            {"ram_used_mb": 0, "ram_total_mb": 0},
            {"load_1m_x100": -1},
            {"load_1m_x100": 1_000_001},
            {"cpu_cores": 0},
            {"cpu_cores": 4097},
            {"cpu_pct_x10": None},
        ]
        for bad in bad_payloads:
            with self.assertRaisesRegex(control.Error, "invalid_metrics"):
                self.api("/runs/claim", {"metrics": bad})
            with self.assertRaisesRegex(control.Error, "invalid_metrics"):
                self.api("/runs/met_job/renew", {"attempt": 1, "metrics": bad})

        # HTTP rejects float metrics via parse_float=reject_number.
        with serving(self.db) as address:
            status, _ = request(address, "/runs/claim", b'{"metrics":{"cpu_pct_x10":12.5}}')
            self.assertEqual(status, 400)

    def test_roles_and_users_cli(self):
        pw_file = self.root / "alice.pw"
        pw_file.write_text("StrongPass123!\n", encoding="utf-8")
        created_role = self.admin(
            "create-role", "--role-id", "data-steward", "--name", "Data Steward",
            "--description", "Read & sync", "--permissions", "overview:read,studio:sync_read",
        )
        self.assertEqual(created_role["role_id"], "data-steward")
        self.assertEqual(created_role["permissions"], ["overview:read", "studio:sync_read"])
        created_user = self.admin(
            "create-user", "--username", "alice", "--role", "data-steward",
            "--display-name", "Alice", "--email", "alice@example.com",
            "--password-file", str(pw_file),
        )
        self.assertEqual(created_user["username"], "alice")
        self.assertNotIn("password_hash", created_user)
        users = self.admin("users")
        self.assertEqual([u["username"] for u in users], ["alice"])
        with self.assertRaisesRegex(control.Error, "role_in_use"):
            self.admin("delete-role", "--role-id", "data-steward")
        with self.assertRaisesRegex(control.Error, "system_role_immutable"):
            self.admin("delete-role", "--role-id", "admin")
        self.assertTrue(self.admin("delete-user", "--username", "alice")["deleted"])
        self.assertTrue(self.admin("delete-role", "--role-id", "data-steward")["deleted"])

    def test_simultaneous_claims_share_one_occurrence(self):
        self.register()
        self.register_linux()
        self.enqueue()
        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(lambda api: api("/runs/claim"), [self.api, self.second] * 4))
        self.assertEqual([item["run_id"] for item in results if item], ["job"])

    def test_permit_cancel_race_is_serialized(self):
        self.launch()

        def request_permit():
            try:
                return self.api("/runs/job/permit", {"attempt": 1})["state"]
            except control.Error as exc:
                self.assertEqual(exc.code, "lease_lost")
                return "cancelled"

        with ThreadPoolExecutor(max_workers=2) as workers:
            permit = workers.submit(request_permit)
            cancel = workers.submit(self.admin, "cancel", "--run-id", "job")
            self.assertEqual(permit.result(), cancel.result()["state"])
        self.assertEqual(self.api("/runs/job", method="GET")["state"], permit.result())

    def test_immutable_manual_and_recurring_work(self):
        self.register()
        self.enqueue("manual", "--due", "2000")
        self.assertIsNone(self.api("/runs/claim"))
        self.assertEqual(self.enqueue("manual")["due"], 2000)
        with self.assertRaisesRegex(control.Error, "run_id_conflict"):
            self.enqueue("manual", "--binding", "v2")
        with self.assertRaisesRegex(control.Error, "reserved_run_id"):
            self.enqueue("sched_x")
        schedule = ["schedule", "--schedule-id", "daily", "--digest", DIGEST,
                    "--due", "1235", "--every-seconds", "60"]
        self.admin(*schedule)
        self.assertIsNone(self.api("/runs/claim"))
        self.admin("pause", "--schedule-id", "daily")
        self.now = 1355
        self.db.tick()
        self.assertEqual(len(self.admin("list")), 1)
        self.admin("resume", "--schedule-id", "daily")
        self.db.tick()
        self.db = self.restart()
        self.assertEqual(self.admin(*schedule)["next_due"], 1295)
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(lambda _: self.db.tick(), range(4)))
        runs = self.admin("list")
        self.assertEqual([row["due"] for row in runs], [2000, 1355, 1295, 1235])
        self.assertEqual(self.api("/runs/claim")["run_id"], runs[-1]["run_id"])

    def _finish_run(self, run_id, *, agent="node", credential=SECRET):
        self.api(f"/runs/{run_id}/permit", {"attempt": 1}, agent=agent, credential=credential)
        self.api(f"/runs/{run_id}/finish", {"attempt": 1, "state": "done"}, agent=agent, credential=credential)

    def test_load_balancer_round_robin_and_failover_grace(self):
        self.register()
        self.register_linux()
        self.db.allow("third", SCOPE, "token", SECRET + b"3")
        self.api("/agents/register", dict(REGISTER, volume="3" * 32, os="linux"),
                 agent="third", credential=SECRET + b"3")
        self.admin("pool-policy", "--strategy", "round_robin", "--grace-seconds", "10", "--online-window", "30")
        workers = [("node", SECRET), ("second", SECRET + b"2"), ("third", SECRET + b"3")]

        # Enqueue 6 jobs sequentially; greedy node polling first yields until peers take turns.
        owners = []
        for idx in range(6):
            rid = f"rr_{idx}"
            self.enqueue(rid)
            claimed_by = None
            for name, cred in workers:
                got = self.api("/runs/claim", agent=name, credential=cred)
                if got:
                    claimed_by = name
                    self._finish_run(rid, agent=name, credential=cred)
                    break
            self.assertIsNotNone(claimed_by)
            owners.append(claimed_by)
        self.assertEqual(owners, ["node", "second", "third", "node", "second", "third"])

        # Failover: third just ran (newest seq=6) so it yields to node/second until grace_seconds passes.
        self.enqueue("rr_failover")
        self.assertIsNone(self.api("/runs/claim", agent="third", credential=SECRET + b"3"))
        self.now += 10
        self.assertEqual(self.api("/runs/claim", agent="third", credential=SECRET + b"3")["run_id"], "rr_failover")

    def test_load_balancer_weighted_distribution_and_drain(self):
        self.register()
        self.register_linux()
        self.admin("weight", "--agent", "node", "--weight", "3")
        self.admin("weight", "--agent", "second", "--weight", "1")
        self.admin("pool-policy", "--strategy", "weighted", "--grace-seconds", "10", "--online-window", "30")

        counts = {"node": 0, "second": 0}
        for idx in range(8):
            rid = f"w_{idx}"
            self.enqueue(rid)
            # Poll both workers repeatedly in alternating order; weighted policy keeps 3:1 ratio.
            order = [("node", SECRET), ("second", SECRET + b"2")] if idx % 2 == 0 else [("second", SECRET + b"2"), ("node", SECRET)]
            for name, cred in order:
                got = self.api("/runs/claim", agent=name, credential=cred)
                if got:
                    counts[name] += 1
                    self._finish_run(rid, agent=name, credential=cred)
                    break
        self.assertEqual(counts, {"node": 6, "second": 2})

        # Draining node stops it from claiming unassigned runs, while still allowing pinned retries.
        self.enqueue("pinned_retry", "--os", "windows")
        self.assertEqual(self.api("/runs/claim", agent="node", credential=SECRET)["run_id"], "pinned_retry")
        self.admin("drain", "--agent", "node")
        self.now += 16
        self.db.tick()  # pinned_retry expires and re-queues pinned to node
        self.enqueue("fresh_job")
        # second takes fresh_job; node still claims its pinned retry even while draining!
        self.assertEqual(self.second("/runs/claim")["run_id"], "fresh_job")
        self.assertEqual(self.api("/runs/claim", agent="node", credential=SECRET)["run_id"], "pinned_retry")
        self.api("/runs/pinned_retry/permit", {"attempt": 2}, agent="node", credential=SECRET)
        self.api("/runs/pinned_retry/finish", {"attempt": 2, "state": "done"}, agent="node", credential=SECRET)
        # After pinned retry finishes, draining node refuses new unassigned work.
        self.enqueue("after_drain")
        self.assertIsNone(self.api("/runs/claim", agent="node", credential=SECRET))
        self.admin("undrain", "--agent", "node")
        self.assertEqual(self.api("/runs/claim", agent="node", credential=SECRET)["run_id"], "after_drain")

    def test_v1_database_migrates_automatically_to_v2(self):
        v1_path = self.root / "legacy_v1.db"
        import sqlite3
        with sqlite3.connect(v1_path) as conn:
            conn.executescript("""
                CREATE TABLE agents (
                    agent TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, auth TEXT NOT NULL, fingerprint TEXT UNIQUE NOT NULL,
                    enabled INTEGER NOT NULL, volume TEXT UNIQUE, os TEXT, arch TEXT, runtime TEXT, binding TEXT
                );
                CREATE TABLE schedules (
                    schedule_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    first_due INTEGER NOT NULL, next_due INTEGER NOT NULL,
                    every_seconds INTEGER NOT NULL CHECK(every_seconds > 0), enabled INTEGER NOT NULL
                );
                CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    due INTEGER NOT NULL, schedule_id TEXT REFERENCES schedules,
                    state TEXT NOT NULL CHECK(state IN ('queued','running','committing','done','failed','cancelled')),
                    attempt INTEGER NOT NULL DEFAULT 0, owner TEXT REFERENCES agents(agent), volume TEXT,
                    expires REAL, code TEXT, UNIQUE(schedule_id,due),
                    CHECK((state = 'running') = (expires IS NOT NULL)),
                    CHECK((owner IS NULL) = (volume IS NULL))
                );
                CREATE TABLE events (
                    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, run_id TEXT,
                    agent TEXT, attempt INTEGER, schedule_id TEXT
                );
                PRAGMA user_version = 1;
            """)
        migrated = control.Ledger(v1_path)
        migrated.allow("legacy1", SCOPE, "token", SECRET)
        agents = migrated.admin(self.cli.parse_args(["--db", str(v1_path), "agents"]))
        self.assertEqual(agents[0]["weight"], 1)
        self.assertEqual(agents[0]["draining"], 0)
        self.assertEqual(agents[0]["runtimes"], ["csv-v1"])

    def test_v4_database_migrates_automatically_to_v5(self):
        import sqlite3
        v4_path = self.root / "legacy_v4.db"
        with sqlite3.connect(v4_path) as conn:
            conn.executescript("""
                CREATE TABLE agents (
                    agent TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, auth TEXT NOT NULL, fingerprint TEXT UNIQUE NOT NULL,
                    enabled INTEGER NOT NULL, volume TEXT UNIQUE, os TEXT, arch TEXT, runtime TEXT, binding TEXT,
                    weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 1 AND 100),
                    draining INTEGER NOT NULL DEFAULT 0 CHECK(draining IN (0, 1)),
                    last_seen REAL,
                    dispatched_count INTEGER NOT NULL DEFAULT 0,
                    last_dispatched_seq INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE pools (
                    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
                    strategy TEXT NOT NULL DEFAULT 'least_loaded'
                        CHECK(strategy IN ('least_loaded','round_robin','weighted','fifo')),
                    grace_seconds INTEGER NOT NULL DEFAULT 5 CHECK(grace_seconds BETWEEN 0 AND 300),
                    online_window_seconds INTEGER NOT NULL DEFAULT 30 CHECK(online_window_seconds BETWEEN 5 AND 600),
                    PRIMARY KEY (tenant, environment, pool)
                );
                CREATE TABLE jobs (
                    job_id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT NOT NULL,
                    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
                    binding TEXT NOT NULL, os TEXT NOT NULL CHECK(os IN ('any','windows','linux')),
                    description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
                );
                CREATE TABLE schedules (
                    schedule_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    first_due INTEGER NOT NULL, next_due INTEGER NOT NULL,
                    every_seconds INTEGER NOT NULL CHECK(every_seconds > 0), enabled INTEGER NOT NULL
                );
                CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    due INTEGER NOT NULL, schedule_id TEXT REFERENCES schedules,
                    state TEXT NOT NULL CHECK(state IN ('queued','running','committing','done','failed','cancelled')),
                    attempt INTEGER NOT NULL DEFAULT 0, owner TEXT REFERENCES agents(agent), volume TEXT,
                    expires REAL, code TEXT, UNIQUE(schedule_id,due),
                    CHECK((state = 'running') = (expires IS NOT NULL)),
                    CHECK((owner IS NULL) = (volume IS NULL))
                );
                CREATE TABLE events (
                    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, run_id TEXT,
                    agent TEXT, attempt INTEGER, schedule_id TEXT
                );
                CREATE TABLE artifacts (
                    digest TEXT PRIMARY KEY,
                    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
                    name TEXT NOT NULL DEFAULT '',
                    output TEXT NOT NULL DEFAULT '',
                    inputs_json TEXT NOT NULL DEFAULT '[]',
                    db_bindings_json TEXT NOT NULL DEFAULT '[]',
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    has_approval INTEGER NOT NULL DEFAULT 0 CHECK(has_approval IN (0, 1)),
                    created_at INTEGER NOT NULL
                );
                PRAGMA user_version = 4;
            """)
        migrated = control.Ledger(v4_path, lease=15, attempts=2, clock=lambda: self.now)
        migrated.allow("legacy4", SCOPE, "token", SECRET)
        agents = migrated.admin(self.cli.parse_args(["--db", str(v4_path), "agents"]))
        self.assertEqual(agents[0]["runtimes"], ["csv-v1"])
        run = migrated.admin(self.cli.parse_args([
            "--db", str(v4_path), "enqueue", "--run-id", "legacy-run", "--digest", DIGEST,
        ]))
        self.assertEqual(run["runtime"], "csv-v1")
        from contextlib import closing
        with closing(sqlite3.connect(v4_path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
            art_cols = {r[1] for r in conn.execute("PRAGMA table_info(artifacts)")}
            self.assertIn("has_connections", art_cols)
            self.assertIn("version", art_cols)
            self.assertIn("rel_path", art_cols)
            run_cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
            self.assertIn("error_message", run_cols)
            agent_cols = {r[1] for r in conn.execute("PRAGMA table_info(agents)")}
            self.assertTrue(
                {"cpu_pct_x10", "ram_used_mb", "ram_total_mb", "load_1m_x100", "cpu_cores", "metrics_at"}
                .issubset(agent_cols)
            )
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for tbl in ("roles", "users", "user_tokens", "studio_configs", "system_settings", "system_secrets", "activity_logs"):
                self.assertIn(tbl, tables)

    def test_v7_artifact_folders_migrate_to_project_and_version_subfolders(self):
        import hashlib
        import sqlite3
        v7_path = self.root / "legacy_v7.db"
        proj_v2 = json.dumps({"version": 2, "name": "Untitled (v2)", "steps": [1], "links": []}).encode("utf-8")
        proj_old = json.dumps({"version": 2, "name": "Untitled", "steps": [], "links": []}).encode("utf-8")
        d_v2 = hashlib.sha256(proj_v2).hexdigest()
        d_old = hashlib.sha256(proj_old).hexdigest()
        rel_v2 = json.dumps({"record": {"runtime": "db-v1", "digest": d_v2, "inputs": [], "db_bindings": ["test"], "output": "db:test/t"}, "signature": "00" * 64}).encode("utf-8")
        rel_old = json.dumps({"record": {"runtime": "db-v1", "digest": d_old, "inputs": [], "db_bindings": ["test"], "output": "db:test/t"}, "signature": "11" * 64}).encode("utf-8")
        for digest, proj, rel in ((d_v2, proj_v2, rel_v2), (d_old, proj_old, rel_old)):
            legacy_dir = self.root / "artifacts" / digest
            legacy_dir.mkdir(parents=True, exist_ok=True)
            (legacy_dir / "project.flow.json").write_bytes(proj)
            (legacy_dir / "release.json").write_bytes(rel)

        with sqlite3.connect(v7_path) as conn:
            conn.executescript("""
                CREATE TABLE agents (
                    agent TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, auth TEXT NOT NULL, fingerprint TEXT UNIQUE NOT NULL,
                    enabled INTEGER NOT NULL, volume TEXT UNIQUE, os TEXT, arch TEXT, runtime TEXT, binding TEXT,
                    runtimes_json TEXT NOT NULL DEFAULT '["csv-v1"]',
                    weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 1 AND 100),
                    draining INTEGER NOT NULL DEFAULT 0 CHECK(draining IN (0, 1)),
                    last_seen REAL,
                    dispatched_count INTEGER NOT NULL DEFAULT 0,
                    last_dispatched_seq INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE pools (
                    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
                    strategy TEXT NOT NULL DEFAULT 'least_loaded'
                        CHECK(strategy IN ('least_loaded','round_robin','weighted','fifo')),
                    grace_seconds INTEGER NOT NULL DEFAULT 5 CHECK(grace_seconds BETWEEN 0 AND 300),
                    online_window_seconds INTEGER NOT NULL DEFAULT 30 CHECK(online_window_seconds BETWEEN 5 AND 600),
                    PRIMARY KEY (tenant, environment, pool)
                );
                CREATE TABLE jobs (
                    job_id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT NOT NULL,
                    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
                    binding TEXT NOT NULL, os TEXT NOT NULL CHECK(os IN ('any','windows','linux')),
                    description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
                );
                CREATE TABLE schedules (
                    schedule_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    first_due INTEGER NOT NULL, next_due INTEGER NOT NULL,
                    every_seconds INTEGER NOT NULL CHECK(every_seconds > 0), enabled INTEGER NOT NULL
                );
                CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                    pool TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL, os TEXT NOT NULL,
                    due INTEGER NOT NULL, schedule_id TEXT REFERENCES schedules,
                    state TEXT NOT NULL CHECK(state IN ('queued','running','committing','done','failed','cancelled')),
                    attempt INTEGER NOT NULL DEFAULT 0, owner TEXT REFERENCES agents(agent), volume TEXT,
                    expires REAL, code TEXT,
                    runtime TEXT NOT NULL DEFAULT 'csv-v1' CHECK(runtime IN ('csv-v1','db-v1')),
                    UNIQUE(schedule_id,due),
                    CHECK((state = 'running') = (expires IS NOT NULL)),
                    CHECK((owner IS NULL) = (volume IS NULL))
                );
                CREATE TABLE events (
                    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, run_id TEXT,
                    agent TEXT, attempt INTEGER, schedule_id TEXT
                );
                CREATE TABLE artifacts (
                    digest TEXT PRIMARY KEY,
                    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
                    name TEXT NOT NULL DEFAULT '',
                    version TEXT NOT NULL DEFAULT '',
                    output TEXT NOT NULL DEFAULT '',
                    inputs_json TEXT NOT NULL DEFAULT '[]',
                    db_bindings_json TEXT NOT NULL DEFAULT '[]',
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    has_approval INTEGER NOT NULL DEFAULT 0 CHECK(has_approval IN (0, 1)),
                    has_connections INTEGER NOT NULL DEFAULT 0 CHECK(has_connections IN (0, 1)),
                    created_at INTEGER NOT NULL
                );
                PRAGMA user_version = 7;
            """)
            conn.execute(
                "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (d_old, "db-v1", "Untitled", "", "db:test/t", "[]", '["test"]', len(proj_old) + len(rel_old), 0, 0, 100),
            )
            conn.execute(
                "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (d_v2, "db-v1", "Untitled", "v2", "db:test/t", "[]", '["test"]', len(proj_v2) + len(rel_v2), 0, 0, 200),
            )

        migrated = control.Ledger(v7_path, lease=15, attempts=2, clock=lambda: self.now)
        migrated.allow("node", SCOPE, "token", SECRET)
        migrated.request("node", "token", SECRET, "POST", "/agents/register", REGISTER)
        arts = {a["digest"]: a for a in migrated.admin(self.cli.parse_args(["--db", str(v7_path), "artifacts"]))}
        self.assertEqual(arts[d_v2]["folder_path"], "untitled/v2")
        self.assertEqual(arts[d_old]["folder_path"], "untitled/unversioned")
        self.assertTrue((self.root / "artifacts" / "untitled" / "v2" / "release.json").is_file())
        self.assertTrue((self.root / "artifacts" / "untitled" / "unversioned" / "release.json").is_file())
        self.assertFalse((self.root / "artifacts" / d_v2).exists())
        self.assertFalse((self.root / "artifacts" / d_old).exists())

        with serving(migrated) as address:
            for digest, raw_rel in ((d_v2, rel_v2), (d_old, rel_old)):
                conn = HTTPConnection(*address, timeout=5)
                try:
                    conn.request(
                        "GET", f"/artifacts/{digest}/release.json", None,
                        {"X-PipeCraft-Agent": "node", "Authorization": "Bearer " + SECRET.decode()},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.read(), raw_rel)
                finally:
                    conn.close()

    def test_artifact_project_and_version_folder_layout_and_safety(self):
        import hashlib

        def push(proj_name, version, step_tag, name_arg=""):
            proj = json.dumps({"version": 2, "name": proj_name, "steps": [step_tag], "links": []}).encode("utf-8")
            digest = hashlib.sha256(proj).hexdigest()
            rel = json.dumps({
                "record": {"runtime": "csv-v1", "digest": digest, "inputs": [], "db_bindings": [], "output": "out.csv"},
                "signature": "00" * 64,
            }).encode("utf-8")
            with self.db.transaction() as (db, now):
                art = control.validate_and_store_artifact(db, self.path, now, proj, rel, name=name_arg, version=version)
            return art, digest, proj

        a1, d1, _ = push("CustomerSync", "v1", "s1", name_arg="CustomerSync")
        a2, d2, p2 = push("CustomerSync (v2)", "v2", "s2", name_arg="")  # strips trailing (v2) from stamped name
        a3, d3, _ = push("Orders", "v1", "o1", name_arg="Orders")
        # Collision: different digest sharing project + version must not overwrite earlier folder
        a2_dup, d2_dup, p2_dup = push("CustomerSync", "v2", "s2-alt", name_arg="CustomerSync")
        # Unsafe names must be sanitized without path traversal or Windows device names
        a_trav, d_trav, _ = push("../evil", "v1..2", "t1", name_arg="../evil")
        a_dev, d_dev, _ = push("CON", "NUL", "t2", name_arg="CON")

        self.assertEqual(a1["folder_path"], "customersync/v1")
        self.assertEqual(a2["name"], "CustomerSync")
        self.assertEqual(a2["folder_path"], "customersync/v2")
        self.assertEqual(a3["folder_path"], "orders/v1")
        self.assertEqual(a2_dup["folder_path"], f"customersync/v2-{d2_dup[:8]}")
        self.assertEqual((self.root / "artifacts" / "customersync" / "v2" / "project.flow.json").read_bytes(), p2)
        self.assertEqual((self.root / "artifacts" / a2_dup["folder_path"] / "project.flow.json").read_bytes(), p2_dup)
        self.assertEqual(a_trav["folder_path"], "evil/v1.2")
        self.assertEqual(a_dev["folder_path"], f"project-{d_dev[:12]}/unversioned")
        for art in (a1, a2, a3, a2_dup, a_trav, a_dev):
            path = (self.root / "artifacts" / art["folder_path"]).resolve()
            self.assertTrue(path.is_relative_to((self.root / "artifacts").resolve()))
            self.assertTrue((path / "release.json").is_file())

    def test_db_v1_routing_inference_and_registration(self):
        db_digest, *_ = self._push_db_artifact()
        self.register()  # csv-v1 only (runtimes omitted)
        self.assertEqual(self.admin("agents")[0]["runtimes"], ["csv-v1"])

        with self.assertRaisesRegex(control.Error, "unsupported"):
            self.api("/agents/register", dict(REGISTER, runtimes=["csv-v1", "bogus"]))
        with self.assertRaisesRegex(control.Error, "invalid_runtimes"):
            self.api("/agents/register", dict(REGISTER, runtimes=[]))
        with self.assertRaisesRegex(control.Error, "invalid_runtimes"):
            self.api("/agents/register", dict(REGISTER, runtimes=None))

        # Auto-infer db-v1 from artifacts table.
        run = self.admin("enqueue", "--run-id", "db-auto", "--digest", db_digest)
        self.assertEqual(run["runtime"], "db-v1")
        # csv-v1-only worker must NOT claim a db-v1 job.
        self.assertIsNone(self.api("/runs/claim"))

        # Enroll a second worker supporting both csv-v1 and db-v1;
        # even though node (csv-v1-only) has fewer dispatches (0 vs 1),
        # db_node must NOT yield to node on a db-v1 run!
        self.db.allow("dbnode", SCOPE, "token", SECRET + b"d")
        self.api(
            "/agents/register",
            dict(REGISTER, volume="3" * 32, os="linux", runtimes=["csv-v1", "db-v1"]),
            agent="dbnode", credential=SECRET + b"d",
        )
        self.admin("weight", "--agent", "dbnode", "--weight", "1")
        self.admin("pool-policy", "--strategy", "least_loaded", "--grace-seconds", "30", "--online-window", "30")
        claim = self.api("/runs/claim", agent="dbnode", credential=SECRET + b"d")
        self.assertEqual(claim["run_id"], "db-auto")
        self.assertEqual(claim["runtime"], "db-v1")

        # Cannot drop db-v1 while holding an active db-v1 run.
        with self.assertRaisesRegex(control.Error, "runtime_in_use"):
            self.api(
                "/agents/register",
                dict(REGISTER, volume="3" * 32, os="linux", runtimes=["csv-v1"]),
                agent="dbnode", credential=SECRET + b"d",
            )
        self.api("/runs/db-auto/permit", {"attempt": 1}, agent="dbnode", credential=SECRET + b"d")
        self.api("/runs/db-auto/finish", {"attempt": 1, "state": "done"}, agent="dbnode", credential=SECRET + b"d")

        # Explicit --runtime override works without artifact row.
        manual_db = self.enqueue("db-explicit", "--runtime", "db-v1")
        self.assertEqual(manual_db["runtime"], "db-v1")
        self.assertIsNone(self.api("/runs/claim"))
        # dbnode (now dispatched_count=1) must NOT yield to idle csv-v1-only node (0)!
        claim2 = self.api("/runs/claim", agent="dbnode", credential=SECRET + b"d")
        self.assertEqual(claim2["run_id"], "db-explicit")
        self.assertEqual(claim2["runtime"], "db-v1")
        self.api("/runs/db-explicit/permit", {"attempt": 1}, agent="dbnode", credential=SECRET + b"d")
        self.api("/runs/db-explicit/finish", {"attempt": 1, "state": "done"}, agent="dbnode", credential=SECRET + b"d")

        # Re-registering to add/remove runtimes when idle succeeds.
        self.api(
            "/agents/register",
            dict(REGISTER, volume="3" * 32, os="linux", runtimes=["csv-v1"]),
            agent="dbnode", credential=SECRET + b"d",
        )
        agents = {a["agent"]: a for a in self.admin("agents")}
        self.assertEqual(agents["dbnode"]["runtimes"], ["csv-v1"])
        self.api("/agents/register", dict(REGISTER, runtimes=["csv-v1", "db-v1"]))
        agents = {a["agent"]: a for a in self.admin("agents")}
        self.assertEqual(agents["node"]["runtimes"], ["csv-v1", "db-v1"])


@contextmanager
def serving(ledger, tls=None, handler=control.Handler):
    with control.Server(("127.0.0.1", 0), ledger, tls) as server:
        server.RequestHandlerClass = handler
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def request(address, path, body, *, tls=None, agent="node", token=SECRET, method="POST"):
    conn = HTTPConnection(*address, timeout=5) if tls is None else HTTPSConnection(
        *address, context=tls, timeout=5)
    headers = {"Content-Type": "application/json", "X-PipeCraft-Agent": agent}
    if token:
        headers["Authorization"] = "Bearer " + token.decode()
    try:
        data = json.dumps(body).encode() if isinstance(body, dict) else body
        conn.request(method, path, data, headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else None
    finally:
        conn.close()


def mint_certificates(root, path, agent):
    cli = control.parser()

    def openssl(*args):
        subprocess.run([OPENSSL, *args], cwd=root, check=True, capture_output=True)

    # A local config avoids injecting both system and test CA extensions.
    (root / "ca.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="utf-8")
    openssl("req", "-config", "ca.cnf", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Test CA", "-keyout", "ca.key", "-out", "ca.crt",
            "-addext", "subjectKeyIdentifier=hash",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name in ("server", "worker", "other"):
        ext = ("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
               if name == "server" else "extendedKeyUsage=clientAuth\n")
        (root / "extensions").write_text(ext + "authorityKeyIdentifier=keyid\n", encoding="utf-8")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
                "-keyout", name + ".key", "-out", name + ".csr")
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-out", name + ".crt", "-extfile", "extensions")
    base = ["--db", str(path)]
    control.execute(cli.parse_args(base + ["allow", "--agent", agent, "--client-cert",
                                           str(root / "worker.crt")]))
    tls = control.tls_context(cli.parse_args(base + [
        "serve", "--cert", str(root / "server.crt"), "--key", str(root / "server.key"),
        "--ca", str(root / "ca.crt")]))
    return tls


class TransportTests(Fixture):
    def test_invalid_rotation_preserves_existing_authorization(self):
        pem = self.root / "bad.crt"
        pem.write_text("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n", encoding="utf-8")
        with self.assertRaises((ssl.SSLError, ValueError)):
            control.execute(self.cli.parse_args(["--db", str(self.path), "allow", "--agent", "node",
                                                 "--client-cert", str(pem)]))
        self.register()

    def test_dev_enrollment_and_http(self):
        secret = self.root / "node.token"
        secret.write_bytes(SECRET + b"\r\n")
        result = control.execute(self.cli.parse_args(
            ["--db", str(self.path), "allow", "--agent", "node", "--token-file", str(secret)]))
        self.assertEqual(result, {"agent": "node", "enabled": True})
        self.assertNotIn(SECRET, self.path.read_bytes())
        with serving(self.db) as address:
            self.assertEqual(request(address, "/agents/register", REGISTER, token=b"x" * 32)[0], 403)
            self.assertEqual(request(address, "/agents/register", REGISTER), (200, {}))
            self.assertEqual(request(address, "/runs/claim", {}), (204, None))
            self.enqueue()
            self.assertEqual(request(address, "/runs/claim", {}), (200, dict(
                run_id="job", digest=DIGEST, binding="v1", runtime="csv-v1", attempt=1, lease_seconds=15)))
            self.assertEqual(request(address, "/runs/job", None, method="GET"),
                             (200, {"state": "running", "attempt": 1}))
            self.assertEqual(request(address, "/runs/job/permit", {"attempt": 1}),
                             (200, {"state": "committing"}))
            self.assertEqual(request(address, "/runs/job/finish", {"attempt": 1, "state": "done"}),
                             (200, {"state": "done"}))

    def test_malformed_json_fields_and_headers(self):
        self.launch()
        with serving(self.db) as address:
            for data in (b'{"attempt":1,"attempt":1}', b'{"attempt":NaN}', b'{"attempt":1.0}',
                         b'{"attempt":true}', b'{"attempt":[]}', b"null", b"{", b"\xff",
                         b'{"attempt":1,"raw":"sensitive text"}'):
                status, error = request(address, "/runs/job/permit", data)
                self.assertEqual(status, 400, data)
                self.assertNotIn("sensitive", str(error))
            self.assertEqual(request(address, "/runs/claim", b"x" * 4097)[0], 413)
            self.assertEqual(request(address, "/runs/claim?raw=sensitive", {})[0], 404)
            conn = HTTPConnection(*address, timeout=5)
            try:
                conn.putrequest("POST", "/runs/claim")
                conn.putheader("X-PipeCraft-Agent", "node")
                conn.putheader("X-PipeCraft-Agent", "node")
                conn.putheader("Authorization", "Bearer " + SECRET.decode())
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", "2")
                conn.endheaders(b"{}")
                self.assertEqual(conn.getresponse().status, 400)
            finally:
                conn.close()
        self.assertEqual(self.api("/runs/job", method="GET")["state"], "running")
        self.assertNotIn(b"sensitive", self.path.read_bytes())

    def test_dev_transport_is_explicit_and_loopback_only(self):
        args = ["--db", str(self.path), "serve"]
        with self.assertRaisesRegex(control.Error, "mtls_required"):
            control.tls_context(self.cli.parse_args(args))
        with self.assertRaisesRegex(control.Error, "loopback_required"):
            control.tls_context(self.cli.parse_args(args + ["--host", "0.0.0.0", "--dev-loopback"]))
        with self.assertRaisesRegex(control.Error, "conflicting_transport_options"):
            control.tls_context(self.cli.parse_args(args + ["--dev-loopback", "--key", "server.key"]))
        with self.assertRaisesRegex(control.Error, "missing_database"):
            control.Ledger(self.root / "absent.db").tick()

    @unittest.skipUnless(Path(OPENSSL).is_file(), "OpenSSL CLI required to mint test certificates")
    def test_mutual_tls_pins_the_approved_leaf(self):
        tls = mint_certificates(self.root, self.path, "node")
        with serving(self.db, tls) as address:
            client = ssl.create_default_context(cafile=str(self.root / "ca.crt"))
            with self.assertRaises(OSError):
                request(address, "/agents/register", REGISTER, tls=client, token=None)
            client.load_cert_chain(self.root / "other.crt", self.root / "other.key")
            self.assertEqual(request(address, "/agents/register", REGISTER, tls=client, token=None)[0], 403)
            client.load_cert_chain(self.root / "worker.crt", self.root / "worker.key")
            self.assertEqual(request(address, "/agents/register", REGISTER, tls=client)[0], 403)
            self.assertEqual(request(address, "/agents/register", REGISTER, tls=client, token=None),
                             (200, {}))
            self.admin("revoke", "--agent", "node")
            self.assertEqual(request(address, "/runs/claim", {}, tls=client, token=None)[0], 403)

    def test_agent_artifact_pull_raw_bytes_auth_and_revocation(self):
        self.register()
        digest, project, release, approval = self._push_db_artifact()
        expected = {
            "project.flow.json": project,
            "release.json": release,
            "approval.json": approval,
        }
        with serving(self.db) as address:
            for fname, raw_bytes in expected.items():
                conn = HTTPConnection(*address, timeout=5)
                try:
                    conn.request(
                        "GET", f"/artifacts/{digest}/{fname}", None,
                        {"X-PipeCraft-Agent": "node", "Authorization": "Bearer " + SECRET.decode()},
                    )
                    resp = conn.getresponse()
                    got = resp.read()
                    self.assertEqual(resp.status, 200, fname)
                    self.assertEqual(got, raw_bytes, fname)
                finally:
                    conn.close()

            # Non-zero body on GET must be rejected.
            self.assertEqual(request(address, f"/artifacts/{digest}/release.json", b"{}", method="GET")[0], 400)
            # Invalid token rejected.
            self.assertEqual(request(address, f"/artifacts/{digest}/release.json", None, token=b"x" * 32, method="GET")[0], 403)
            # Traversal and unknown files rejected.
            self.assertEqual(request(address, f"/artifacts/{digest}/../control.db", None, method="GET")[0], 404)
            self.assertEqual(request(address, f"/artifacts/{digest}/other.json", None, method="GET")[0], 404)
            self.assertEqual(request(address, f"/artifacts/{'0' * 64}/release.json", None, method="GET")[0], 404)
            self.assertEqual(request(address, "/artifacts/not-a-digest/release.json", None, method="GET")[0], 400)

            # Live revocation blocks artifact pulls immediately.
            self.admin("revoke", "--agent", "node")
            self.assertEqual(request(address, f"/artifacts/{digest}/release.json", None, method="GET")[0], 403)

    def test_agent_http_and_scheduler_tick_record_activity_logs(self):
        import log_store
        self.register()
        with serving(self.db) as address:
            # Idle 204 /runs/claim poll must be skipped when log_read_polls=False.
            self.assertEqual(request(address, "/runs/claim", {}), (204, None))
            _, idle_rows = self.db.log_sink._query_local({"action": "agent_request", "path": "/runs/claim"})
            self.assertEqual([r for r in idle_rows if r["status_code"] == 204], [])

            # Auth denial (403) must ALWAYS be logged even when log_read_polls=False.
            self.assertEqual(request(address, "/runs/claim", {}, token=b"z" * 32)[0], 403)
            total_denied, denied_rows = self.db.log_sink._query_local({"action": "auth_denied"})
            self.assertGreaterEqual(total_denied, 1)
            self.assertEqual(denied_rows[0]["source"], "control_api")
            self.assertNotIn(b"z" * 32, json.dumps(denied_rows).encode())

            # Enable log_read_polls and verify idle 204 claim poll is logged.
            cfg, _ = log_store.validate_log_config({"log_read_polls": True})
            with self.db.transaction() as (db, now):
                db.execute(
                    "INSERT INTO system_settings(setting_key,version,value_json,updated_by,updated_at) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json, version=version+1",
                    (log_store.SETTING_KEY, 1, json.dumps(cfg), "test", int(now)),
                )
            self.db.log_sink.invalidate_cache()
            self.assertEqual(request(address, "/runs/claim", {}), (204, None))
            _, poll_rows = self.db.log_sink._query_local({"action": "agent_request"})
            self.assertTrue(any(r["path"] == "/runs/claim" and r["status_code"] == 204 for r in poll_rows))

        # Scheduler tick records expired_queued with source='scheduler'.
        self.admin("enqueue", "--run-id", "exp-log", "--digest", DIGEST)
        self.db.request("node", "token", SECRET, "POST", "/runs/claim", {})
        self.now += 20
        self.db.tick()
        _, exp_rows = self.db.log_sink._query_local({"action": "expired_queued"})
        self.assertEqual(len(exp_rows), 1)
        self.assertEqual(exp_rows[0]["source"], "scheduler")
        self.assertEqual(exp_rows[0]["actor"], "scheduler")


if __name__ == "__main__":
    unittest.main()
