"""PostgreSQL storage for the single-writer pilot. Loaded only for @DSN_FILE."""

from contextlib import contextmanager
import json
import re


SCHEMA_VERSION = 3
WRITER_LOCK = int.from_bytes(b"pcledger", "big")


class LedgerError(Exception):
    """Only fixed error codes may cross the control API boundary."""


class Connection:
    private_mode = True

    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, params=()):
        # Shared ledger SQL uses ? only as a positional placeholder. Values
        # always go to the driver separately, including literal '%' and '?'.
        if params:
            statement = statement.replace("%", "%%").replace("?", "%s")
            return self.connection.execute(statement, params)
        return self.connection.execute(statement)


def _schema(common, private):
    # PostgreSQL has no implicit rowid. Preserve insertion order for equal
    # due times, and the same integer event sequence as SQLite. Use 64-bit
    # UTC timestamps and sub-second lease deadlines on both backends.
    for statement in (common + "\n" + private).split(";"):
        sql = statement.strip()
        # The legacy bundled-artifact API is SQLite-only. The private
        # deployment has only release references in its catalog.
        if not sql or sql.startswith(("PRAGMA user_version", "CREATE TABLE artifacts (")):
            continue
        sql = re.sub(r"\bINTEGER\b", "BIGINT", sql)
        sql = re.sub(r"\bREAL\b", "DOUBLE PRECISION", sql)
        if sql.startswith("CREATE TABLE events ("):
            sql = sql.replace("seq BIGINT PRIMARY KEY",
                              "seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY")
        if sql.startswith("CREATE TABLE activity_logs ("):
            sql = sql.replace("id BIGINT PRIMARY KEY",
                              "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY")
        if sql.startswith("CREATE TABLE runs ("):
            sql = sql.replace("CREATE TABLE runs (",
                              "CREATE TABLE runs (rowid BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,")
        yield sql


def _rows(cursor):
    # Match SQLite's SELECT * result, where rowid stays internal to ordering.
    names = [item.name for item in cursor.description] if cursor.description else []
    if "rowid" not in names:
        return lambda values: dict(zip(names, values))
    return lambda values: {k: v for k, v in zip(names, values) if k != "rowid"}


def _connect(psycopg, secret):
    try:
        with secret.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384 or b"\0" in raw:
            raise LedgerError("invalid_postgres_config")
        dsn = raw.decode("utf-8-sig").strip()
        if not psycopg.conninfo.conninfo_to_dict(dsn).get("dbname"):
            raise LedgerError("invalid_postgres_config")
    except (OSError, ValueError, psycopg.Error):
        raise LedgerError("invalid_postgres_config") from None
    return psycopg.connect(dsn, row_factory=_rows, connect_timeout=5,
                           application_name="pipecraft-control", client_encoding="UTF8")


def _initialize(db, common, private, create):
    # All control API, scheduler, CI and console processes take the same
    # transaction-scoped lock on this database. Acquire it before sampling
    # time or reading state. READ COMMITTED sees the preceding writer's commit
    # even if this connection queued behind it. Never hold it during execution.
    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
    db.execute("SET LOCAL lock_timeout = '5s'")
    db.execute("SET LOCAL statement_timeout = '15s'")
    db.execute("SET LOCAL idle_in_transaction_session_timeout = '15s'")
    db.execute("SET LOCAL synchronous_commit = on")
    db.execute("SET LOCAL search_path TO pg_catalog, pg_temp")
    db.execute("SELECT pg_advisory_xact_lock(?)", (WRITER_LOCK,))
    exists = db.execute("SELECT to_regnamespace('pipecraft') IS NOT NULL AS present").fetchone()["present"]
    if not exists:
        if not create:
            raise LedgerError("missing_database")
        db.execute("CREATE SCHEMA pipecraft")
    # PostgreSQL searches pg_catalog first when it is implicit. Never include
    # public or another user's schema in control-plane name resolution.
    db.execute("SET LOCAL search_path TO pipecraft, pg_temp")
    if not exists:
        for sql in _schema(common, private):
            db.execute(sql)
        db.execute("CREATE TABLE ledger_schema (version INTEGER PRIMARY KEY)")
        db.execute("INSERT INTO ledger_schema VALUES (?)", (SCHEMA_VERSION,))
    elif db.execute("SELECT to_regclass('pipecraft.ledger_schema') AS metadata").fetchone()["metadata"] is None:
        raise LedgerError("unexpected_database")
    versions = db.execute("SELECT version FROM ledger_schema").fetchall()
    if versions == [{"version": 1}]:
        for stmt in (
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS cpu_pct_x10 BIGINT CHECK(cpu_pct_x10 IS NULL OR cpu_pct_x10 BETWEEN 0 AND 1000)",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS ram_used_mb BIGINT CHECK(ram_used_mb IS NULL OR ram_used_mb >= 0)",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS ram_total_mb BIGINT CHECK(ram_total_mb IS NULL OR ram_total_mb > 0)",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS load_1m_x100 BIGINT CHECK(load_1m_x100 IS NULL OR load_1m_x100 >= 0)",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS cpu_cores BIGINT CHECK(cpu_cores IS NULL OR cpu_cores BETWEEN 1 AND 4096)",
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS metrics_at DOUBLE PRECISION",
        ):
            db.execute(stmt)
        db.execute("UPDATE ledger_schema SET version=2")
        versions = [{"version": 2}]
    if versions == [{"version": 2}]:
        for stmt in (
            """CREATE TABLE IF NOT EXISTS system_settings (
                setting_key TEXT PRIMARY KEY,
                version BIGINT NOT NULL DEFAULT 1,
                value_json TEXT NOT NULL DEFAULT '{}',
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at BIGINT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS system_secrets (
                secret_key TEXT PRIMARY KEY,
                secret_value TEXT NOT NULL DEFAULT '',
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at BIGINT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS activity_logs (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                at BIGINT NOT NULL,
                at_ms BIGINT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info','warn','error')),
                source TEXT NOT NULL DEFAULT 'control_center',
                category TEXT NOT NULL DEFAULT 'system',
                action TEXT NOT NULL,
                actor TEXT,
                actor_role TEXT,
                method TEXT,
                path TEXT,
                status_code BIGINT,
                duration_ms BIGINT,
                client_ip TEXT,
                run_id TEXT,
                agent TEXT,
                schedule_id TEXT,
                resource TEXT,
                error_code TEXT,
                message TEXT,
                details_json TEXT
            )""",
            "CREATE INDEX IF NOT EXISTS activity_logs_at ON activity_logs(at DESC, id DESC)",
            "CREATE INDEX IF NOT EXISTS activity_logs_cat_at ON activity_logs(category, at DESC)",
            "CREATE INDEX IF NOT EXISTS activity_logs_action_at ON activity_logs(action, at DESC)",
            "CREATE INDEX IF NOT EXISTS activity_logs_actor_at ON activity_logs(actor, at DESC)",
            "CREATE INDEX IF NOT EXISTS activity_logs_run ON activity_logs(run_id)",
            "CREATE INDEX IF NOT EXISTS activity_logs_agent ON activity_logs(agent)",
        ):
            db.execute(stmt)
        admin_perms = json.dumps([
            "overview:read",
            "runs:write",
            "jobs:write",
            "schedules:write",
            "artifacts:write",
            "agents:write",
            "studio:sync_read",
            "studio:sync_write",
            "users:manage",
            "logging:manage",
        ], separators=(",", ":"))
        db.execute(
            "UPDATE roles SET permissions_json=? WHERE role_id='admin' AND is_system=1",
            (admin_perms,),
        )
        db.execute("UPDATE ledger_schema SET version=?", (SCHEMA_VERSION,))
        versions = db.execute("SELECT version FROM ledger_schema").fetchall()
    if versions != [{"version": SCHEMA_VERSION}]:
        raise LedgerError("unsupported_database")


@contextmanager
def transaction(secret, common, private, *, create):
    try:
        import psycopg
    except ImportError:
        raise LedgerError("postgres_driver_required") from None
    try:
        with _connect(psycopg, secret) as conn:
            db = Connection(conn)
            _initialize(db, common, private, create)
            now = db.execute("SELECT EXTRACT(EPOCH FROM clock_timestamp())::double precision AS now").fetchone()
            yield db, now["now"]
            # psycopg commits on clean exit, rolls back on any exception, and
            # closes the connection before the caller can acknowledge a grant.
    except psycopg.Error:
        raise LedgerError("postgres_unavailable") from None
