"""PostgreSQL storage for the single-writer pilot. Loaded only for @DSN_FILE."""

from contextlib import contextmanager
import re


SCHEMA_VERSION = 4
WRITER_LOCK = int.from_bytes(b"pcledger", "big")


class LedgerError(RuntimeError):
    """Only fixed error codes may cross the control API boundary."""


class Connection:
    private_mode = True

    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, params=()):
        # Shared ledger SQL uses ? only as a positional placeholder. Values
        # always go to the driver separately, including literal '%' and '?'.
        # Raw cursors used by the log store expect the driver's default
        # tuples. Only ledger queries need named rows and an implicit rowid.
        cursor = self.connection.cursor(row_factory=_rows)
        if params:
            statement = statement.replace("%", "%%").replace("?", "%s")
            return cursor.execute(statement, params)
        return cursor.execute(statement)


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
        if sql.startswith(("CREATE TABLE activity_logs (", "CREATE TABLE IF NOT EXISTS activity_logs (")):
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
    return psycopg.connect(dsn, connect_timeout=5,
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
    if len(versions) != 1:
        raise LedgerError("unsupported_database")
    version = versions[0]["version"]
    if version in (1, 2, 3):
        _upgrade(db)
        db.execute("UPDATE ledger_schema SET version=?", (SCHEMA_VERSION,))
    elif version != SCHEMA_VERSION:
        raise LedgerError("unsupported_database")


def _upgrade(db):
    # The original PostgreSQL v1 predates roles and run diagnostics. Some
    # deployments got those tables on fresh creation without a version bump.
    # Apply the additive migrations in dependency order, even for those with
    # telemetry or logging already installed. The writer lock protects DDL,
    # role seeding and the version marker in one rollback-safe transaction.
    from control import (MIGRATE_V8_TO_V9, MIGRATE_V9_TO_V10, MIGRATE_V10_TO_V11,
                         MIGRATE_V11_TO_V12, seed_default_roles)

    migrations = (*MIGRATE_V8_TO_V9, *MIGRATE_V9_TO_V10, *MIGRATE_V10_TO_V11, *MIGRATE_V11_TO_V12)
    for sql in _schema(";".join(migrations), ""):
        if sql.startswith("ALTER TABLE "):
            sql = sql.replace(" ADD COLUMN ", " ADD COLUMN IF NOT EXISTS ", 1)
        db.execute(sql)
    seed_default_roles(db, _server_time(db))


def _server_time(db):
    return db.execute("SELECT EXTRACT(EPOCH FROM clock_timestamp())::double precision AS now").fetchone()["now"]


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
            yield db, _server_time(db)
            # A helper may catch a driver error and return normally. PostgreSQL
            # would then treat COMMIT as ROLLBACK. Never acknowledge a permit
            # or other transition when the transaction has already aborted.
            if conn.info.transaction_status != psycopg.pq.TransactionStatus.INTRANS:
                raise LedgerError("postgres_unavailable")
            # psycopg commits on clean exit, rolls back on any exception, and
            # closes the connection before the caller can acknowledge a grant.
    except psycopg.Error:
        raise LedgerError("postgres_unavailable") from None
