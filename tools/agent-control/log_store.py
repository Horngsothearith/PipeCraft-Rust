"""Multi-database activity logging engine for PipeCraft Control Center & control plane.

Supports local SQLite (DB Lite, default) as well as external SQLite files,
PostgreSQL (psycopg v3 / psycopg2), MySQL / MariaDB (pymysql / mysql.connector),
and SQL Server (pyodbc). Never writes passwords, tokens, cookies, CSRF values,
or DSNs to log records, diagnostics, or error messages.
"""

from contextlib import closing, contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import threading
import time


LOG_BACKENDS = ("sqlite", "postgresql", "mysql", "sqlserver")
SSL_MODES = ("prefer", "require", "verify-full", "disable")
DEFAULT_PORTS = {"postgresql": 5432, "mysql": 3306, "sqlserver": 1433}
SQL_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
ENV_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
DEVICE = re.compile(r"con|aux|prn|nul|com[0-9]|lpt[0-9]")
SETTING_KEY = "logging_config"
SECRET_KEY = "logging_db_password"
MAX_DETAILS_BYTES = 4096

CONFIG_BOOL_KEYS = (
    "enabled",
    "log_everything",
    "auto_create_table",
    "fallback_to_local",
    "log_auth",
    "log_operations",
    "log_api_requests",
    "log_agent_traffic",
    "log_errors",
    "log_read_polls",
)

DEFAULT_LOG_CONFIG = {
    "enabled": True,
    "log_everything": True,
    "backend": "sqlite",
    "sqlite_path": "",
    "host": "",
    "port": 5432,
    "database": "",
    "schema": "public",
    "table": "activity_logs",
    "username": "",
    "password_env": "",
    "ssl_mode": "prefer",
    "odbc_driver": "ODBC Driver 18 for SQL Server",
    "connect_timeout": 5,
    "auto_create_table": True,
    "fallback_to_local": True,
    "retention_days": 90,
    "log_auth": True,
    "log_operations": True,
    "log_api_requests": True,
    "log_agent_traffic": True,
    "log_errors": True,
    "log_read_polls": False,
}

POLLING_CONSOLE_PATHS = frozenset({"/api/overview", "/api/auth/session", "/api/logs", "/api/updates"})

ACTION_CATEGORY_MAP = {
    # Auth
    "user_login": "auth",
    "login_success": "auth",
    "login_failed": "auth",
    "logout": "auth",
    "auth_denied": "auth",
    # API / HTTP
    "http_request": "api",
    "agent_request": "agent",
    # Runs
    "enqueued": "run",
    "claimed": "run",
    "committing": "run",
    "done": "run",
    "failed": "run",
    "cancelled": "run",
    "expired_queued": "run",
    "expired_failed": "run",
    # Schedules
    "scheduled": "schedule",
    "pause": "schedule",
    "resume": "schedule",
    # Jobs
    "job_registered": "job",
    "job_deleted": "job",
    # Artifacts / releases
    "artifact_pushed": "artifact",
    "release_registered": "artifact",
    "release_revoked": "artifact",
    "ci_allowed": "artifact",
    "ci_revoked": "artifact",
    # Agents
    "allowed": "agent",
    "registered": "agent",
    "revoked": "agent",
    "drain": "agent",
    "undrain": "agent",
    "weight_updated": "agent",
    # Pools
    "pool_policy": "pool",
    # Users & roles
    "user_created": "user",
    "user_updated": "user",
    "user_deleted": "user",
    "role_created": "role",
    "role_updated": "role",
    "role_deleted": "role",
    # Studio config
    "studio_config_updated": "config",
    # Logging config
    "log_config_updated": "logging",
    "log_config_tested": "logging",
    "log_db_migrated": "logging",
    "logs_purged": "logging",
    # System / updates
    "update_check": "system",
}

LOG_COLUMNS = (
    "at",
    "at_ms",
    "level",
    "source",
    "category",
    "action",
    "actor",
    "actor_role",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "client_ip",
    "run_id",
    "agent",
    "schedule_id",
    "resource",
    "error_code",
    "message",
    "details_json",
)

SELECT_COLUMNS = ("id",) + LOG_COLUMNS

_SECRET_DETAIL_KEYS = frozenset({
    "password",
    "plain_password",
    "protectedpassword",
    "protected_password",
    "password_hash",
    "token",
    "access_token",
    "csrf_token",
    "secret",
    "authorization",
    "cookie",
    "client_cert_pem",
    "dsn",
    "private_key",
})

_DRIVER_HINTS = {
    "sqlite": "Built into Python (sqlite3).",
    "postgresql": "Install psycopg[binary] or psycopg2-binary.",
    "mysql": "Install pymysql or mysql-connector-python.",
    "sqlserver": "Install pyodbc and Microsoft ODBC Driver 18 for SQL Server.",
}

_LOCAL_STATE = threading.local()


def _ctx_stack():
    stack = getattr(_LOCAL_STATE, "actor_stack", None)
    if stack is None:
        stack = []
        _LOCAL_STATE.actor_stack = stack
    return stack


def _tx_stack():
    stack = getattr(_LOCAL_STATE, "tx_stack", None)
    if stack is None:
        stack = []
        _LOCAL_STATE.tx_stack = stack
    return stack


def current_actor_context():
    stack = _ctx_stack()
    return dict(stack[-1]) if stack else {}


@contextmanager
def actor_context(*, actor=None, actor_role=None, client_ip=None, source=None, override=True):
    stack = _ctx_stack()
    base = dict(stack[-1]) if stack else {}
    updates = {
        "actor": actor,
        "actor_role": actor_role,
        "client_ip": client_ip,
        "source": source,
    }
    for key, val in updates.items():
        if val is not None and (override or not base.get(key)):
            base[key] = val
    stack.append(base)
    try:
        yield base
    finally:
        stack.pop()


def begin_tx_buffer():
    _tx_stack().append([])


def append_tx_entry(entry):
    stack = _tx_stack()
    if stack:
        stack[-1].append(entry)
        return True
    return False


def peek_tx_buffer():
    stack = _tx_stack()
    return list(stack[-1]) if stack else []


def pop_tx_buffer():
    stack = _tx_stack()
    if stack:
        return stack.pop()
    return []


def category_for_action(action):
    return ACTION_CATEGORY_MAP.get(str(action or ""), "system")


def sanitize_text(raw, *, secrets_to_scrub=(), max_len=1024):
    if raw is None:
        return None
    text = str(raw).replace("\x00", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    text = "".join(ch for ch in text if ch == "\n" or (ord(ch) >= 32 and ord(ch) != 127))
    for secret in secrets_to_scrub:
        if isinstance(secret, str) and len(secret) >= 3:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(
        r"(?i)\b(password|pwd|secret|token|apikey|api_key)(\s*[:=]\s*)(?:\{[^}\r\n]*\}|[^;\s,\r\n\"']+)",
        r"\1\2[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", text)
    text = re.sub(r"\bpcu_[a-f0-9]{16,128}\b", "pcu_[REDACTED]", text)
    text = text.strip()
    if not text:
        return None
    if len(text) > max_len:
        text = text[: max_len - 3].rstrip() + "..."
    return text


def _scrub_obj(value, *, secrets_to_scrub=(), depth=0):
    if depth > 5:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_text(value, secrets_to_scrub=secrets_to_scrub, max_len=512) or ""
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:64]:
            key = str(k)[:80]
            if key.lower() in _SECRET_DETAIL_KEYS:
                out[key] = "[REDACTED]"
            else:
                out[key] = _scrub_obj(v, secrets_to_scrub=secrets_to_scrub, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_obj(v, secrets_to_scrub=secrets_to_scrub, depth=depth + 1) for v in list(value)[:64]]
    return sanitize_text(str(value), secrets_to_scrub=secrets_to_scrub, max_len=256) or ""


def sanitize_details(obj, *, secrets_to_scrub=()):
    if obj is None:
        return None
    if isinstance(obj, str):
        try:
            parsed = json.loads(obj)
        except ValueError:
            clean = sanitize_text(obj, secrets_to_scrub=secrets_to_scrub, max_len=MAX_DETAILS_BYTES)
            return clean
        obj = parsed
    scrubbed = _scrub_obj(obj, secrets_to_scrub=secrets_to_scrub)
    encoded = json.dumps(scrubbed, separators=(",", ":"), ensure_ascii=False)
    if len(encoded.encode("utf-8")) > MAX_DETAILS_BYTES:
        encoded = json.dumps({"truncated": True, "preview": encoded[:1024]}, separators=(",", ":"), ensure_ascii=False)
    return encoded


def normalize_entry(raw, *, secrets_to_scrub=()):
    now_f = float(raw.get("at_f", raw.get("at", time.time())))
    at = int(raw["at"]) if raw.get("at") is not None else int(now_f)
    at_ms = int(raw["at_ms"]) if raw.get("at_ms") is not None else int(now_f * 1000)
    level = str(raw.get("level") or "info").lower()
    if level not in ("info", "warn", "error"):
        level = "info"
    action = str(raw.get("action") or "event")[:64]
    source = str(raw.get("source") or "control_center")[:32]
    category = str(raw.get("category") or category_for_action(action))[:32]

    def _opt_str(key, max_len):
        val = raw.get(key)
        if val is None or val == "":
            return None
        return sanitize_text(val, secrets_to_scrub=secrets_to_scrub, max_len=max_len)

    def _opt_int(key):
        val = raw.get(key)
        if val is None or isinstance(val, bool):
            return None
        try:
            return int(val)
        except (TypeError, ValueError):
            return None

    return {
        "at": at,
        "at_ms": at_ms,
        "level": level,
        "source": source,
        "category": category,
        "action": action,
        "actor": _opt_str("actor", 128),
        "actor_role": _opt_str("actor_role", 64),
        "method": _opt_str("method", 16),
        "path": _opt_str("path", 256),
        "status_code": _opt_int("status_code"),
        "duration_ms": _opt_int("duration_ms"),
        "client_ip": _opt_str("client_ip", 64),
        "run_id": _opt_str("run_id", 64),
        "agent": _opt_str("agent", 64),
        "schedule_id": _opt_str("schedule_id", 64),
        "resource": _opt_str("resource", 160),
        "error_code": _opt_str("error_code", 64),
        "message": _opt_str("message", 1024),
        "details_json": sanitize_details(raw.get("details_json", raw.get("details")), secrets_to_scrub=secrets_to_scrub),
        "is_poll": bool(raw.get("is_poll", False)),
    }


def _check_valid(cond, msg="invalid_log_config"):
    if not cond:
        raise ValueError(msg)


def _validate_sqlite_path(path_str):
    _check_valid(isinstance(path_str, str) and len(path_str) <= 512)
    cleaned = path_str.strip()
    if not cleaned:
        return ""
    _check_valid(
        "\x00" not in cleaned
        and "\r" not in cleaned
        and "\n" not in cleaned
        and "?" not in cleaned
        and not cleaned.lower().startswith("file:")
    )
    p = Path(cleaned)
    _check_valid(".." not in p.parts)
    for part in p.parts:
        stem = part.split(".")[0].lower()
        _check_valid(not DEVICE.fullmatch(stem))
    suffix = p.suffix.lower()
    _check_valid(suffix in (".db", ".sqlite", ".sqlite3"))
    return cleaned


def validate_log_config(raw, *, private_mode=False):
    """Validate and normalize a logging configuration payload.

    Returns (normalized_config, password_action) where password_action is:
      ("keep", None) | ("set", password_str) | ("clear", None)
    """
    _check_valid(isinstance(raw, dict))
    allowed_keys = set(DEFAULT_LOG_CONFIG.keys()) | {"password", "clear_password"}
    _check_valid(set(raw.keys()).issubset(allowed_keys))

    cfg = dict(DEFAULT_LOG_CONFIG)
    backend = raw.get("backend", cfg["backend"])
    _check_valid(isinstance(backend, str) and backend in LOG_BACKENDS)
    cfg["backend"] = backend

    for key in CONFIG_BOOL_KEYS:
        if key in raw and raw[key] is not None:
            _check_valid(type(raw[key]) is bool)
            cfg[key] = raw[key]

    if "sqlite_path" in raw and raw["sqlite_path"] is not None:
        cfg["sqlite_path"] = _validate_sqlite_path(raw["sqlite_path"])
    else:
        cfg["sqlite_path"] = ""

    host = raw.get("host", "")
    _check_valid(isinstance(host, str) and len(host) <= 255)
    host = host.strip()
    _check_valid("\x00" not in host and not any(ch.isspace() or ch in ";{}" for ch in host))
    cfg["host"] = host

    port_default = DEFAULT_PORTS.get(backend, 5432)
    port_raw = raw.get("port", port_default)
    if port_raw in (None, ""):
        port = port_default
    else:
        _check_valid(type(port_raw) is int and 1 <= port_raw <= 65535)
        port = port_raw
    cfg["port"] = port

    database = raw.get("database", "")
    _check_valid(isinstance(database, str) and len(database) <= 128)
    database = database.strip()
    _check_valid("\x00" not in database and "\r" not in database and "\n" not in database and ";" not in database)
    cfg["database"] = database

    default_schema = "public" if backend == "postgresql" else ("dbo" if backend == "sqlserver" else "")
    schema_raw = raw.get("schema", default_schema)
    _check_valid(isinstance(schema_raw, str))
    schema = schema_raw.strip()
    if backend == "mysql":
        if schema:
            _check_valid(SQL_IDENT.fullmatch(schema) is not None)
        schema = ""
    elif backend in ("postgresql", "sqlserver"):
        schema = schema or default_schema
        _check_valid(SQL_IDENT.fullmatch(schema) is not None)
    else:
        if schema:
            _check_valid(SQL_IDENT.fullmatch(schema) is not None)
    cfg["schema"] = schema

    table_raw = raw.get("table", DEFAULT_LOG_CONFIG["table"])
    _check_valid(isinstance(table_raw, str))
    table = table_raw.strip() or DEFAULT_LOG_CONFIG["table"]
    _check_valid(SQL_IDENT.fullmatch(table) is not None)
    cfg["table"] = table

    username = raw.get("username", "")
    _check_valid(isinstance(username, str) and len(username) <= 128)
    username = username.strip()
    _check_valid("\x00" not in username and "\r" not in username and "\n" not in username and ";" not in username)
    cfg["username"] = username

    pw_env = raw.get("password_env", "")
    _check_valid(isinstance(pw_env, str) and len(pw_env) <= 128)
    pw_env = pw_env.strip()
    if pw_env:
        _check_valid(ENV_VAR_NAME.fullmatch(pw_env) is not None)
    cfg["password_env"] = pw_env

    ssl_mode = raw.get("ssl_mode", DEFAULT_LOG_CONFIG["ssl_mode"])
    _check_valid(isinstance(ssl_mode, str) and ssl_mode in SSL_MODES)
    cfg["ssl_mode"] = ssl_mode

    odbc_driver = raw.get("odbc_driver", DEFAULT_LOG_CONFIG["odbc_driver"])
    _check_valid(isinstance(odbc_driver, str) and len(odbc_driver) <= 128)
    odbc_driver = odbc_driver.strip() or DEFAULT_LOG_CONFIG["odbc_driver"]
    _check_valid(
        "\x00" not in odbc_driver
        and "\r" not in odbc_driver
        and "\n" not in odbc_driver
        and not any(ch in ";{}" for ch in odbc_driver)
    )
    cfg["odbc_driver"] = odbc_driver

    timeout_raw = raw.get("connect_timeout", DEFAULT_LOG_CONFIG["connect_timeout"])
    _check_valid(type(timeout_raw) is int and 1 <= timeout_raw <= 60)
    cfg["connect_timeout"] = timeout_raw

    retention_raw = raw.get("retention_days", DEFAULT_LOG_CONFIG["retention_days"])
    _check_valid(type(retention_raw) is int and 0 <= retention_raw <= 3650)
    cfg["retention_days"] = retention_raw

    if backend != "sqlite":
        _check_valid(bool(cfg["host"]) and bool(cfg["database"]))

    clear_pw = raw.get("clear_password", False)
    _check_valid(type(clear_pw) is bool)
    password = raw.get("password", None)
    if password is not None:
        _check_valid(isinstance(password, str) and len(password) <= 512 and "\x00" not in password)
    if clear_pw and password:
        raise ValueError("invalid_log_config")
    if clear_pw:
        pw_action = ("clear", None)
    elif password:
        pw_action = ("set", password)
    else:
        pw_action = ("keep", None)

    return cfg, pw_action


def uses_builtin_ledger(cfg, *, private_mode=False):
    return cfg.get("backend", "sqlite") == "sqlite" and not (cfg.get("sqlite_path") or "").strip()


def resolve_connect_host(host):
    target = (host or "").strip()
    override = (os.environ.get("PIPECRAFT_LOCALHOST_HOST") or "").strip()
    if override and target.lower() in ("localhost", "127.0.0.1"):
        return override
    return target


def resolve_sqlite_path(sqlite_path, ledger_path):
    raw = (sqlite_path or "").strip()
    if not raw:
        return Path(ledger_path).resolve() if ledger_path is not None else None
    p = Path(raw)
    if p.is_absolute():
        return p.resolve()
    base = Path(ledger_path).resolve().parent if ledger_path is not None else Path.cwd()
    return (base / p).resolve()


def target_label(cfg, *, ledger_path=None, private_mode=False):
    backend = cfg.get("backend", "sqlite")
    table = cfg.get("table", "activity_logs")
    if backend == "sqlite":
        raw_path = (cfg.get("sqlite_path") or "").strip()
        if not raw_path:
            if private_mode:
                return f"Built-in ledger (PostgreSQL · pipecraft.{table})"
            name = Path(ledger_path).name if ledger_path else "control.db"
            return f"SQLite (DB Lite · {name})"
        return f"SQLite (custom file · {raw_path})"
    host = cfg.get("host") or "?"
    port = cfg.get("port") or DEFAULT_PORTS.get(backend, 0)
    db_name = cfg.get("database") or "?"
    if backend == "postgresql":
        schema = cfg.get("schema") or "public"
        return f"PostgreSQL · {host}:{port}/{db_name} ({schema}.{table})"
    if backend == "mysql":
        return f"MySQL · {host}:{port}/{db_name} ({table})"
    if backend == "sqlserver":
        schema = cfg.get("schema") or "dbo"
        return f"SQL Server · {host}:{port}/{db_name} ({schema}.{table})"
    return f"{backend} · {host}:{port}/{db_name} ({table})"


def public_log_config(cfg, *, has_password=False, ledger_path=None, private_mode=False):
    out = {k: cfg.get(k, DEFAULT_LOG_CONFIG[k]) for k in DEFAULT_LOG_CONFIG}
    if out.get("password_env"):
        pw_source = "env"
    elif has_password:
        pw_source = "stored"
    else:
        pw_source = "none"
    out["has_password"] = bool(has_password)
    out["password_source"] = pw_source
    out["target_label"] = target_label(out, ledger_path=ledger_path, private_mode=private_mode)
    out["uses_builtin_ledger"] = uses_builtin_ledger(out, private_mode=private_mode)
    return out


def _has_module(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def available_drivers():
    pg_driver = "psycopg" if _has_module("psycopg") else ("psycopg2" if _has_module("psycopg2") else None)
    my_driver = "pymysql" if _has_module("pymysql") else ("mysql.connector" if _has_module("mysql.connector") else None)
    ms_driver = "pyodbc" if _has_module("pyodbc") else None
    return {
        "sqlite": {"available": True, "driver": "sqlite3", "install_hint": _DRIVER_HINTS["sqlite"]},
        "postgresql": {"available": pg_driver is not None, "driver": pg_driver, "install_hint": _DRIVER_HINTS["postgresql"]},
        "mysql": {"available": my_driver is not None, "driver": my_driver, "install_hint": _DRIVER_HINTS["mysql"]},
        "sqlserver": {"available": ms_driver is not None, "driver": ms_driver, "install_hint": _DRIVER_HINTS["sqlserver"]},
    }


def _quote_ident(backend, name):
    if not SQL_IDENT.fullmatch(name):
        raise ValueError("invalid_log_config")
    if backend == "mysql":
        return f"`{name}`"
    if backend == "sqlserver":
        return f"[{name}]"
    return f'"{name}"'


def _qualified_table(backend, cfg):
    tbl = _quote_ident(backend, cfg["table"])
    if backend in ("postgresql", "sqlserver"):
        default_schema = "public" if backend == "postgresql" else "dbo"
        schema = cfg.get("schema") or default_schema
        return f"{_quote_ident(backend, schema)}.{tbl}"
    return tbl


def _placeholder(backend):
    return "?" if backend in ("sqlite", "sqlserver") else "%s"


def _index_names(table):
    base = table[:40]
    return {
        "at": f"ix_{base}_at",
        "cat_at": f"ix_{base}_cat_at",
        "action_at": f"ix_{base}_action_at",
        "actor_at": f"ix_{base}_actor_at",
        "run": f"ix_{base}_run",
        "agent": f"ix_{base}_agent",
    }


def _create_table_and_indexes_sql(backend, cfg):
    qtable = _qualified_table(backend, cfg)
    ix = _index_names(cfg["table"])
    if backend == "sqlite":
        return [
            f"""CREATE TABLE IF NOT EXISTS {qtable} (
                id INTEGER PRIMARY KEY,
                at INTEGER NOT NULL,
                at_ms INTEGER NOT NULL,
                level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info','warn','error')),
                source TEXT NOT NULL DEFAULT 'control_center',
                category TEXT NOT NULL DEFAULT 'system',
                action TEXT NOT NULL,
                actor TEXT, actor_role TEXT, method TEXT, path TEXT,
                status_code INTEGER, duration_ms INTEGER, client_ip TEXT,
                run_id TEXT, agent TEXT, schedule_id TEXT, resource TEXT,
                error_code TEXT, message TEXT, details_json TEXT
            )""",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['at'])} ON {qtable}(at DESC, id DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['cat_at'])} ON {qtable}(category, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['action_at'])} ON {qtable}(action, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['actor_at'])} ON {qtable}(actor, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['run'])} ON {qtable}(run_id)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['agent'])} ON {qtable}(agent)",
        ]
    if backend == "postgresql":
        return [
            f"""CREATE TABLE IF NOT EXISTS {qtable} (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                at BIGINT NOT NULL,
                at_ms BIGINT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info','warn','error')),
                source TEXT NOT NULL DEFAULT 'control_center',
                category TEXT NOT NULL DEFAULT 'system',
                action TEXT NOT NULL,
                actor TEXT, actor_role TEXT, method TEXT, path TEXT,
                status_code BIGINT, duration_ms BIGINT, client_ip TEXT,
                run_id TEXT, agent TEXT, schedule_id TEXT, resource TEXT,
                error_code TEXT, message TEXT, details_json TEXT
            )""",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['at'])} ON {qtable}(at DESC, id DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['cat_at'])} ON {qtable}(category, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['action_at'])} ON {qtable}(action, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['actor_at'])} ON {qtable}(actor, at DESC)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['run'])} ON {qtable}(run_id)",
            f"CREATE INDEX IF NOT EXISTS {_quote_ident(backend, ix['agent'])} ON {qtable}(agent)",
        ]
    if backend == "mysql":
        return [
            f"""CREATE TABLE IF NOT EXISTS {qtable} (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                at BIGINT NOT NULL,
                at_ms BIGINT NOT NULL,
                level VARCHAR(16) NOT NULL DEFAULT 'info',
                source VARCHAR(32) NOT NULL DEFAULT 'control_center',
                category VARCHAR(32) NOT NULL DEFAULT 'system',
                action VARCHAR(64) NOT NULL,
                actor VARCHAR(128), actor_role VARCHAR(64), method VARCHAR(16), path VARCHAR(255),
                status_code INT, duration_ms INT, client_ip VARCHAR(64),
                run_id VARCHAR(64), agent VARCHAR(64), schedule_id VARCHAR(64), resource VARCHAR(160),
                error_code VARCHAR(64), message TEXT, details_json TEXT
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
        ]
    if backend == "sqlserver":
        schema = cfg.get("schema") or "dbo"
        table = cfg["table"]
        obj_literal = f"{schema}.{table}"
        return [
            f"""IF OBJECT_ID(N'{obj_literal}', N'U') IS NULL
            CREATE TABLE {qtable} (
                id BIGINT IDENTITY(1,1) PRIMARY KEY,
                [at] BIGINT NOT NULL,
                at_ms BIGINT NOT NULL,
                [level] NVARCHAR(16) NOT NULL DEFAULT N'info',
                [source] NVARCHAR(32) NOT NULL DEFAULT N'control_center',
                category NVARCHAR(32) NOT NULL DEFAULT N'system',
                [action] NVARCHAR(64) NOT NULL,
                actor NVARCHAR(128), actor_role NVARCHAR(64), method NVARCHAR(16), [path] NVARCHAR(255),
                status_code INT, duration_ms INT, client_ip NVARCHAR(64),
                run_id NVARCHAR(64), agent NVARCHAR(64), schedule_id NVARCHAR(64), [resource] NVARCHAR(160),
                error_code NVARCHAR(64), [message] NVARCHAR(MAX), details_json NVARCHAR(MAX)
            )""",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['at']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['at'])} ON {qtable}([at] DESC, id DESC)",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['cat_at']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['cat_at'])} ON {qtable}(category, [at] DESC)",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['action_at']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['action_at'])} ON {qtable}([action], [at] DESC)",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['actor_at']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['actor_at'])} ON {qtable}(actor, [at] DESC)",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['run']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['run'])} ON {qtable}(run_id)",
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{ix['agent']}' AND object_id = OBJECT_ID(N'{obj_literal}')) CREATE INDEX {_quote_ident(backend, ix['agent'])} ON {qtable}(agent)",
        ]
    raise ValueError("invalid_log_config")


def _mysql_ensure_indexes(cur, cfg):
    qtable = _qualified_table("mysql", cfg)
    ix = _index_names(cfg["table"])
    specs = (
        (ix["at"], "(at DESC, id DESC)"),
        (ix["cat_at"], "(category, at DESC)"),
        (ix["action_at"], "(action, at DESC)"),
        (ix["actor_at"], "(actor, at DESC)"),
        (ix["run"], "(run_id)"),
        (ix["agent"], "(agent)"),
    )
    for name, cols_sql in specs:
        cur.execute(
            "SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=%s AND index_name=%s LIMIT 1",
            (cfg["table"], name),
        )
        if cur.fetchone() is None:
            cur.execute(f"CREATE INDEX {_quote_ident('mysql', name)} ON {qtable}{cols_sql}")


def _col_ref(backend, name):
    if backend == "sqlserver" and name in ("at", "level", "source", "action", "path", "resource", "message"):
        return f"[{name}]"
    return _quote_ident(backend, name) if backend in ("mysql", "sqlserver") else name


def _insert_sql(backend, cfg):
    qtable = _qualified_table(backend, cfg)
    cols = ", ".join(_col_ref(backend, c) for c in LOG_COLUMNS)
    ph = ", ".join(_placeholder(backend) for _ in LOG_COLUMNS)
    return f"INSERT INTO {qtable} ({cols}) VALUES ({ph})"


def _entry_tuple(entry):
    return tuple(entry[c] for c in LOG_COLUMNS)


def _execute_cur(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params) if params else cur.execute(sql)
    return cur


def _fetch_all_dicts(cur):
    cols = [d[0] for d in (cur.description or ())]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def _fetch_one_scalar(cur, default=None):
    row = cur.fetchone()
    if row is None:
        return default
    if isinstance(row, dict):
        return next(iter(row.values()), default)
    if hasattr(row, "keys"):
        try:
            return row[0]
        except Exception:
            return default
    return row[0]


def ensure_schema(conn, backend, cfg):
    stmts = _create_table_and_indexes_sql(backend, cfg)
    if backend == "sqlite":
        for stmt in stmts:
            conn.execute(stmt)
        return
    cur = conn.cursor()
    try:
        for stmt in stmts:
            cur.execute(stmt)
        if backend == "mysql":
            _mysql_ensure_indexes(cur, cfg)
    finally:
        cur.close()


def _table_exists(conn, backend, cfg):
    if backend == "sqlite":
        cur = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
            (cfg["table"],),
        )
        return cur.fetchone() is not None
    cur = conn.cursor()
    try:
        if backend == "postgresql":
            schema = cfg.get("schema") or "public"
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema=%s AND table_name=%s LIMIT 1",
                (schema, cfg["table"]),
            )
            return cur.fetchone() is not None
        if backend == "mysql":
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=%s LIMIT 1",
                (cfg["table"],),
            )
            return cur.fetchone() is not None
        if backend == "sqlserver":
            schema = cfg.get("schema") or "dbo"
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema=? AND table_name=?",
                (schema, cfg["table"]),
            )
            return cur.fetchone() is not None
    finally:
        cur.close()
    return False


def _server_version(conn, backend):
    if backend == "sqlite":
        return f"SQLite {sqlite3.sqlite_version}"
    cur = conn.cursor()
    try:
        if backend in ("postgresql", "mysql"):
            cur.execute("SELECT VERSION()")
            return str(_fetch_one_scalar(cur, ""))[:120]
        if backend == "sqlserver":
            cur.execute("SELECT @@VERSION")
            text = str(_fetch_one_scalar(cur, ""))
            return text.splitlines()[0][:120] if text else ""
    finally:
        cur.close()
    return ""


def _build_where(backend, filters):
    ph = _placeholder(backend)
    clauses = []
    params = []
    for key in ("level", "source", "category", "action", "actor", "run_id", "agent"):
        val = (filters or {}).get(key)
        if val:
            clauses.append(f"{_col_ref(backend, key)} = {ph}")
            params.append(str(val))
    search = ((filters or {}).get("search") or "").strip()
    if search:
        like_val = f"%{search.lower()}%"
        search_cols = ("action", "message", "actor", "path", "run_id", "agent", "resource", "error_code")
        ors = [f"LOWER(COALESCE({_col_ref(backend, c)}, '')) LIKE {ph}" for c in search_cols]
        clauses.append("(" + " OR ".join(ors) + ")")
        params.extend([like_val] * len(search_cols))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, tuple(params)


def insert_entries(conn, backend, cfg, entries):
    if not entries:
        return 0
    sql = _insert_sql(backend, cfg)
    rows = [_entry_tuple(normalize_entry(e)) for e in entries]
    if backend == "sqlite":
        conn.executemany(sql, rows)
        return len(rows)
    cur = conn.cursor()
    try:
        cur.executemany(sql, rows)
        return len(rows)
    finally:
        cur.close()


def insert_entries_into_ledger_db(db, entries, *, private_mode=False):
    """Insert entries directly inside an active Control Ledger transaction."""
    if not entries:
        return 0
    backend = "postgresql" if private_mode else "sqlite"
    cfg = {"table": "activity_logs", "schema": "pipecraft"}
    cols = ", ".join(LOG_COLUMNS)
    ph = ", ".join("?" for _ in LOG_COLUMNS)
    # Ledger wrappers (both sqlite3.Connection and postgres_ledger.Connection)
    # accept ? placeholders when params are provided.
    sql = f"INSERT INTO activity_logs ({cols}) VALUES ({ph})"
    for entry in entries:
        row = _entry_tuple(normalize_entry(entry))
        db.execute(sql, row)
    return len(entries)


def query_entries(conn, backend, cfg, filters=None):
    filters = filters or {}
    limit = max(1, min(int(filters.get("limit") or 200), 1000))
    offset = max(0, int(filters.get("offset") or 0))
    qtable = _qualified_table(backend, cfg)
    ph = _placeholder(backend)
    where, params = _build_where(backend, filters)
    sel_cols = ", ".join(_col_ref(backend, c) for c in SELECT_COLUMNS)
    count_sql = f"SELECT COUNT(*) FROM {qtable}{where}"
    if backend == "sqlserver":
        data_sql = (
            f"SELECT {sel_cols} FROM {qtable}{where} "
            f"ORDER BY [at] DESC, id DESC OFFSET {ph} ROWS FETCH NEXT {ph} ROWS ONLY"
        )
        data_params = params + (offset, limit)
    else:
        data_sql = (
            f"SELECT {sel_cols} FROM {qtable}{where} "
            f"ORDER BY {_col_ref(backend, 'at')} DESC, id DESC LIMIT {ph} OFFSET {ph}"
        )
        data_params = params + (limit, offset)
    if backend == "sqlite":
        total = int(_fetch_one_scalar(conn.execute(count_sql, params), 0) or 0)
        rows = _fetch_all_dicts(conn.execute(data_sql, data_params))
        return total, rows
    cur = conn.cursor()
    try:
        cur.execute(count_sql, params)
        total = int(_fetch_one_scalar(cur, 0) or 0)
        cur.execute(data_sql, data_params)
        rows = _fetch_all_dicts(cur)
        return total, rows
    finally:
        cur.close()


def count_entries(conn, backend, cfg):
    qtable = _qualified_table(backend, cfg)
    if backend == "sqlite":
        return int(_fetch_one_scalar(conn.execute(f"SELECT COUNT(*) FROM {qtable}"), 0) or 0)
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT COUNT(*) FROM {qtable}")
        return int(_fetch_one_scalar(cur, 0) or 0)
    finally:
        cur.close()


def purge_older_than(conn, backend, cfg, cutoff_ts):
    qtable = _qualified_table(backend, cfg)
    ph = _placeholder(backend)
    sql = f"DELETE FROM {qtable} WHERE {_col_ref(backend, 'at')} < {ph}"
    if backend == "sqlite":
        cur = conn.execute(sql, (int(cutoff_ts),))
        return max(0, int(cur.rowcount or 0))
    cur = conn.cursor()
    try:
        cur.execute(sql, (int(cutoff_ts),))
        return max(0, int(cur.rowcount or 0))
    finally:
        cur.close()


def _open_connection(cfg, password, *, ledger_path=None):
    backend = cfg["backend"]
    timeout = int(cfg.get("connect_timeout") or 5)
    if backend == "sqlite":
        db_path = resolve_sqlite_path(cfg.get("sqlite_path", ""), ledger_path)
        if db_path is None:
            raise RuntimeError("sqlite_path_unavailable")
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(db_path), timeout=max(5, timeout), isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute(f"PRAGMA busy_timeout={max(5000, timeout * 1000)}")
        return conn, "sqlite3"

    host = resolve_connect_host(cfg["host"])
    port = int(cfg.get("port") or DEFAULT_PORTS[backend])
    database = cfg["database"]
    username = cfg.get("username") or ""
    ssl_mode = cfg.get("ssl_mode") or "prefer"

    if backend == "postgresql":
        try:
            import psycopg
            conn = psycopg.connect(
                host=host,
                port=port,
                dbname=database,
                user=username or None,
                password=password or None,
                connect_timeout=timeout,
                sslmode=ssl_mode,
                application_name="pipecraft-logs",
                client_encoding="UTF8",
                autocommit=False,
            )
            return conn, "psycopg"
        except ImportError:
            pass
        try:
            import psycopg2
            conn = psycopg2.connect(
                host=host,
                port=port,
                dbname=database,
                user=username or None,
                password=password or None,
                connect_timeout=timeout,
                sslmode=ssl_mode,
                application_name="pipecraft-logs",
            )
            conn.autocommit = False
            return conn, "psycopg2"
        except ImportError:
            raise RuntimeError("driver_not_installed") from None

    if backend == "mysql":
        try:
            import pymysql
            kwargs = {
                "host": host,
                "port": port,
                "database": database,
                "user": username,
                "password": password or "",
                "connect_timeout": timeout,
                "charset": "utf8mb4",
                "autocommit": False,
            }
            if ssl_mode == "require":
                kwargs["ssl"] = {"check_hostname": False, "verify_mode": ssl.CERT_NONE}
            elif ssl_mode == "verify-full":
                kwargs["ssl"] = {"check_hostname": True, "verify_mode": ssl.CERT_REQUIRED}
            elif ssl_mode == "prefer":
                kwargs["ssl"] = {"check_hostname": False, "verify_mode": ssl.CERT_NONE}
            return pymysql.connect(**kwargs), "pymysql"
        except ImportError:
            pass
        try:
            import mysql.connector
            kwargs = {
                "host": host,
                "port": port,
                "database": database,
                "user": username,
                "password": password or "",
                "connection_timeout": timeout,
                "charset": "utf8mb4",
                "autocommit": False,
                "ssl_disabled": ssl_mode == "disable",
                "ssl_verify_cert": ssl_mode == "verify-full",
            }
            return mysql.connector.connect(**kwargs), "mysql.connector"
        except ImportError:
            raise RuntimeError("driver_not_installed") from None

    if backend == "sqlserver":
        try:
            import pyodbc
        except ImportError:
            raise RuntimeError("driver_not_installed") from None
        driver = cfg.get("odbc_driver") or DEFAULT_LOG_CONFIG["odbc_driver"]
        parts = [
            f"DRIVER={{{driver}}}",
            f"SERVER={host},{port}",
            f"DATABASE={database}",
        ]
        if username:
            parts.append(f"UID={username}")
            escaped_pw = (password or "").replace("}", "}}")
            parts.append(f"PWD={{{escaped_pw}}}")
        else:
            parts.append("Trusted_Connection=yes")
        if ssl_mode == "disable":
            parts.append("Encrypt=no")
        elif ssl_mode == "verify-full":
            parts.append("Encrypt=yes")
            parts.append("TrustServerCertificate=no")
        else:
            parts.append("Encrypt=yes")
            parts.append("TrustServerCertificate=yes")
        conn_str = ";".join(parts)
        return pyodbc.connect(conn_str, timeout=timeout, autocommit=False), "pyodbc"

    raise ValueError("invalid_log_config")


def test_connection(cfg, password, *, ledger_path=None, private_mode=False, create_table=False):
    label = target_label(cfg, ledger_path=ledger_path, private_mode=private_mode)
    t0 = time.monotonic()
    conn = None
    secrets_to_scrub = (password,) if password else ()
    try:
        conn, driver = _open_connection(cfg, password, ledger_path=ledger_path)
        backend = cfg["backend"]
        if create_table and cfg.get("auto_create_table", True):
            if backend == "sqlite":
                conn.execute("BEGIN IMMEDIATE")
            ensure_schema(conn, backend, cfg)
            conn.commit()
        exists = _table_exists(conn, backend, cfg)
        version = _server_version(conn, backend)
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": True,
            "latency_ms": latency_ms,
            "driver": driver,
            "server_version": version,
            "table_exists": exists,
            "target_label": label,
        }
    except RuntimeError as exc:
        code = str(exc) if str(exc) in ("driver_not_installed", "sqlite_path_unavailable") else "log_db_connection_failed"
        detail = _DRIVER_HINTS.get(cfg.get("backend", ""), code) if code == "driver_not_installed" else code
        return {"ok": False, "error": code, "detail": detail, "target_label": label}
    except Exception as exc:
        detail = sanitize_text(str(exc), secrets_to_scrub=secrets_to_scrub, max_len=300) or "Connection failed."
        return {
            "ok": False,
            "error": "log_db_connection_failed",
            "detail": detail,
            "target_label": label,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def should_log(cfg, entry):
    if not cfg.get("enabled", True):
        return False
    if entry.get("is_poll") and not cfg.get("log_read_polls", False):
        return False
    if cfg.get("log_everything", True):
        return True
    level = entry.get("level", "info")
    if level == "error" and cfg.get("log_errors", True):
        return True
    cat = entry.get("category") or category_for_action(entry.get("action"))
    if cat == "auth":
        return bool(cfg.get("log_auth", True))
    if cat == "api":
        return bool(cfg.get("log_api_requests", True))
    if cat == "agent" and entry.get("source") == "control_api":
        return bool(cfg.get("log_agent_traffic", True))
    if level == "error":
        return bool(cfg.get("log_errors", True))
    return bool(cfg.get("log_operations", True))


def resolve_effective_password(cfg, stored_password):
    env_name = (cfg.get("password_env") or "").strip()
    if env_name:
        return os.environ.get(env_name, "")
    return stored_password or ""


def _read_config_from_db(db):
    # Disregard external sinks and stored sink passwords from older backups.
    # Production audit destinations are provisioned outside the web console.
    if os.environ.get("PIPECRAFT_PRODUCTION") == "1":
        return dict(DEFAULT_LOG_CONFIG), "", {"version": 0, "updated_by": "", "updated_at": 0}
    row = db.execute("SELECT version, value_json, updated_by, updated_at FROM system_settings WHERE setting_key=?", (SETTING_KEY,)).fetchone()
    sec = db.execute("SELECT secret_value FROM system_secrets WHERE secret_key=?", (SECRET_KEY,)).fetchone()
    stored_pw = sec["secret_value"] if sec and sec["secret_value"] else ""
    if not row:
        return dict(DEFAULT_LOG_CONFIG), stored_pw, {"version": 0, "updated_by": "", "updated_at": 0}
    try:
        parsed = json.loads(row["value_json"] or "{}")
        if not isinstance(parsed, dict):
            parsed = {}
    except ValueError:
        parsed = {}
    cfg = dict(DEFAULT_LOG_CONFIG)
    for key in DEFAULT_LOG_CONFIG:
        if key in parsed and parsed[key] is not None:
            cfg[key] = parsed[key]
    meta = {
        "version": int(row["version"]),
        "updated_by": row["updated_by"] or "",
        "updated_at": int(row["updated_at"] or 0),
    }
    return cfg, stored_pw, meta


class LogSinkManager:
    """Thread-safe log routing, external DB pooling, fallback, migration, and query manager."""

    CACHE_TTL_SECONDS = 2.0

    def __init__(self, ledger):
        self._ledger = ledger
        self._lock = threading.Lock()
        self._cache_at = 0.0
        self._cached_cfg = dict(DEFAULT_LOG_CONFIG)
        self._cached_stored_pw = ""
        self._cached_meta = {"version": 0, "updated_by": "", "updated_at": 0}
        self._ext_conn = None
        self._ext_key = None
        self._ext_driver = None
        self._last_write_at = None
        self._last_error = None
        self._last_error_at = None
        self._fallback_count = 0

    def invalidate_cache(self):
        with self._lock:
            self._cache_at = 0.0
            self._close_ext_locked()

    def _close_ext_locked(self):
        if self._ext_conn is not None:
            try:
                self._ext_conn.close()
            except Exception:
                pass
        self._ext_conn = None
        self._ext_key = None
        self._ext_driver = None

    def _open_local_ro_or_rw(self, *, readonly=False):
        if self._ledger.private_mode:
            import postgres_ledger
            import control
            return postgres_ledger.transaction(
                self._ledger.dsn_file, control.SCHEMA, control.PRIVATE_SCHEMA, create=False
            )
        uri = self._ledger.path.resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rw")
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return closing(conn)

    def _load_config_from_ledger(self):
        try:
            if self._ledger.private_mode:
                with self._open_local_ro_or_rw() as (db, _):
                    return _read_config_from_db(db)
            if not self._ledger.path or not self._ledger.path.is_file():
                return dict(DEFAULT_LOG_CONFIG), "", {"version": 0, "updated_by": "", "updated_at": 0}
            with self._open_local_ro_or_rw(readonly=True) as db:
                ver = db.execute("PRAGMA user_version").fetchone()[0]
                if ver < 12:
                    return dict(DEFAULT_LOG_CONFIG), "", {"version": 0, "updated_by": "", "updated_at": 0}
                return _read_config_from_db(db)
        except Exception:
            return dict(DEFAULT_LOG_CONFIG), "", {"version": 0, "updated_by": "", "updated_at": 0}

    def get_config_state(self, *, force_refresh=False):
        now = time.monotonic()
        with self._lock:
            if not force_refresh and self._cache_at > 0 and (now - self._cache_at) < self.CACHE_TTL_SECONDS:
                return dict(self._cached_cfg), self._cached_stored_pw, dict(self._cached_meta)
        cfg, stored_pw, meta = self._load_config_from_ledger()
        with self._lock:
            self._cached_cfg = dict(cfg)
            self._cached_stored_pw = stored_pw
            self._cached_meta = dict(meta)
            self._cache_at = time.monotonic()
        return cfg, stored_pw, meta

    def commit_in_tx_or_defer(self, db, pending_entries, *, private_mode=False):
        """Filter entries using the in-transaction config.

        If logging targets the built-in ledger database, inserts rows directly
        into `db` for atomic commit/rollback and returns []. Otherwise returns
        the filtered entries to be flushed after commit.
        """
        if not pending_entries:
            return []
        try:
            cfg, stored_pw, meta = _read_config_from_db(db)
        except Exception:
            cfg, stored_pw, meta = dict(DEFAULT_LOG_CONFIG), "", {"version": 0, "updated_by": "", "updated_at": 0}
        with self._lock:
            self._cached_cfg = dict(cfg)
            self._cached_stored_pw = stored_pw
            self._cached_meta = dict(meta)
            self._cache_at = time.monotonic()
        eligible = [e for e in pending_entries if should_log(cfg, e)]
        if not eligible:
            return []
        if uses_builtin_ledger(cfg, private_mode=private_mode):
            insert_entries_into_ledger_db(db, eligible, private_mode=private_mode)
            with self._lock:
                self._last_write_at = int(time.time())
                self._last_error = None
                self._last_error_at = None
            return []
        return eligible

    def _ext_cache_key(self, cfg, password):
        return (
            cfg["backend"],
            cfg.get("sqlite_path", ""),
            cfg.get("host", ""),
            cfg.get("port", 0),
            cfg.get("database", ""),
            cfg.get("schema", ""),
            cfg.get("table", ""),
            cfg.get("username", ""),
            password,
            cfg.get("ssl_mode", ""),
            cfg.get("odbc_driver", ""),
            cfg.get("connect_timeout", 5),
        )

    def _ensure_ext_conn_locked(self, cfg, password):
        key = self._ext_cache_key(cfg, password)
        if self._ext_conn is not None and self._ext_key == key:
            return self._ext_conn, self._ext_driver
        self._close_ext_locked()
        conn, driver = _open_connection(cfg, password, ledger_path=self._ledger.path)
        if cfg.get("auto_create_table", True):
            if cfg["backend"] == "sqlite":
                conn.execute("BEGIN IMMEDIATE")
            ensure_schema(conn, cfg["backend"], cfg)
            conn.commit()
        self._ext_conn = conn
        self._ext_key = key
        self._ext_driver = driver
        return conn, driver

    def _write_local_fallback(self, entries):
        if not entries:
            return
        try:
            if self._ledger.private_mode:
                with self._open_local_ro_or_rw() as (db, _):
                    insert_entries_into_ledger_db(db, entries, private_mode=True)
            elif self._ledger.path and self._ledger.path.is_file():
                with closing(sqlite3.connect(
                    self._ledger.path.resolve().as_uri() + "?mode=rw",
                    uri=True, timeout=5, isolation_level=None,
                )) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    insert_entries_into_ledger_db(conn, entries, private_mode=False)
                    conn.commit()
        except Exception:
            pass

    def write_batch_safe(self, entries):
        """Write normalized entries to the configured backend, never raising."""
        if not entries:
            return
        try:
            cfg, stored_pw, _ = self.get_config_state()
            eligible = [normalize_entry(e) for e in entries if should_log(cfg, e)]
            if not eligible:
                return
            if uses_builtin_ledger(cfg, private_mode=self._ledger.private_mode):
                self._write_local_fallback(eligible)
                with self._lock:
                    self._last_write_at = int(time.time())
                    self._last_error = None
                    self._last_error_at = None
                return

            password = resolve_effective_password(cfg, stored_pw)
            scrub = (password,) if password else ()
            last_exc = None
            with self._lock:
                for attempt in range(2):
                    try:
                        conn, _ = self._ensure_ext_conn_locked(cfg, password)
                        if cfg["backend"] == "sqlite":
                            conn.execute("BEGIN IMMEDIATE")
                        insert_entries(conn, cfg["backend"], cfg, eligible)
                        conn.commit()
                        # HTTP requests use different threads. A custom SQLite
                        # file must be closed by its writer, including on Windows.
                        # Only pool the network database connections.
                        if cfg["backend"] == "sqlite":
                            self._close_ext_locked()
                        self._last_write_at = int(time.time())
                        self._last_error = None
                        self._last_error_at = None
                        return
                    except Exception as exc:
                        last_exc = exc
                        self._close_ext_locked()
                        if attempt == 0:
                            continue
                self._last_error = sanitize_text(str(last_exc), secrets_to_scrub=scrub, max_len=300) or "log_db_unavailable"
                self._last_error_at = int(time.time())
                if cfg.get("fallback_to_local", True):
                    self._fallback_count += len(eligible)
            if cfg.get("fallback_to_local", True):
                self._write_local_fallback(eligible)
        except Exception:
            pass

    def record(self, **fields):
        """Record a single event immediately using the active actor context."""
        ctx = current_actor_context()
        payload = {
            "at_f": time.time(),
            "source": fields.pop("source", None) or ctx.get("source") or "control_center",
            "actor": fields.pop("actor", None) if "actor" in fields else ctx.get("actor"),
            "actor_role": fields.pop("actor_role", None) if "actor_role" in fields else ctx.get("actor_role"),
            "client_ip": fields.pop("client_ip", None) if "client_ip" in fields else ctx.get("client_ip"),
            **fields,
        }
        entry = normalize_entry(payload)
        self.write_batch_safe([entry])

    def record_agent_http(self, *, agent, method, path, status_code, duration_ms, client_ip, error_code=None, run_id=None):
        is_poll = method == "POST" and path == "/runs/claim" and status_code == 204
        level = "error" if status_code >= 500 else ("warn" if status_code >= 400 else "info")
        action = "auth_denied" if status_code in (401, 403) else "agent_request"
        category = "auth" if status_code in (401, 403) else "agent"
        self.write_batch_safe([normalize_entry({
            "at_f": time.time(),
            "level": level,
            "source": "control_api",
            "category": category,
            "action": action,
            "actor": agent or "anonymous",
            "actor_role": "agent",
            "method": method,
            "path": path,
            "status_code": status_code,
            "duration_ms": duration_ms,
            "client_ip": client_ip,
            "run_id": run_id,
            "agent": agent,
            "error_code": error_code,
            "message": f"{method} {path} -> {status_code}" + (f" ({error_code})" if error_code else ""),
            "is_poll": is_poll,
        })])

    def _query_local(self, filters):
        if self._ledger.private_mode:
            with self._open_local_ro_or_rw() as (db, _):
                # postgres_ledger.Connection wraps psycopg connection
                return query_entries(
                    db.connection,
                    "postgresql",
                    {"schema": "pipecraft", "table": "activity_logs"},
                    filters,
                )
        with self._open_local_ro_or_rw(readonly=True) as conn:
            return query_entries(conn, "sqlite", {"table": "activity_logs"}, filters)

    def _count_local(self):
        try:
            if self._ledger.private_mode:
                with self._open_local_ro_or_rw() as (db, _):
                    return count_entries(
                        db.connection,
                        "postgresql",
                        {"schema": "pipecraft", "table": "activity_logs"},
                    )
            if not self._ledger.path or not self._ledger.path.is_file():
                return 0
            with self._open_local_ro_or_rw(readonly=True) as conn:
                return count_entries(conn, "sqlite", {"table": "activity_logs"})
        except Exception:
            return 0

    def query_logs(self, filters=None, *, store="active"):
        cfg, stored_pw, _ = self.get_config_state()
        use_local = store == "local" or uses_builtin_ledger(cfg, private_mode=self._ledger.private_mode)
        if use_local:
            total, rows = self._query_local(filters)
            active_label = target_label(
                {"backend": "sqlite", "sqlite_path": "", "table": "activity_logs"},
                ledger_path=self._ledger.path,
                private_mode=self._ledger.private_mode,
            )
            return {
                "server_time": int(time.time()),
                "store": "local" if store == "local" else "active",
                "backend": "postgresql" if self._ledger.private_mode else "sqlite",
                "target_label": active_label,
                "fallback_used": False,
                "error": None,
                "total": total,
                "logs": rows,
            }
        password = resolve_effective_password(cfg, stored_pw)
        label = target_label(cfg, ledger_path=self._ledger.path, private_mode=self._ledger.private_mode)
        conn = None
        try:
            conn, _ = _open_connection(cfg, password, ledger_path=self._ledger.path)
            if not _table_exists(conn, cfg["backend"], cfg):
                return {
                    "server_time": int(time.time()),
                    "store": "active",
                    "backend": cfg["backend"],
                    "target_label": label,
                    "fallback_used": False,
                    "error": None,
                    "total": 0,
                    "logs": [],
                }
            total, rows = query_entries(conn, cfg["backend"], cfg, filters)
            return {
                "server_time": int(time.time()),
                "store": "active",
                "backend": cfg["backend"],
                "target_label": label,
                "fallback_used": False,
                "error": None,
                "total": total,
                "logs": rows,
            }
        except Exception as exc:
            scrub = (password,) if password else ()
            sanitized = sanitize_text(str(exc), secrets_to_scrub=scrub, max_len=200)
            with self._lock:
                self._last_error = sanitized or "log_db_unavailable"
                self._last_error_at = int(time.time())
            if cfg.get("fallback_to_local", True):
                total, rows = self._query_local(filters)
                return {
                    "server_time": int(time.time()),
                    "store": "local",
                    "backend": cfg["backend"],
                    "target_label": label,
                    "fallback_used": True,
                    "error": "log_db_unavailable",
                    "total": total,
                    "logs": rows,
                }
            raise RuntimeError("log_db_unavailable") from None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _read_local_rows_for_migration(self):
        if self._ledger.private_mode:
            with self._open_local_ro_or_rw() as (db, _):
                _, log_rows = query_entries(
                    db.connection, "postgresql", {"schema": "pipecraft", "table": "activity_logs"}, {"limit": 1000, "offset": 0}
                )
                all_logs = []
                offset = 0
                while True:
                    total, chunk = query_entries(
                        db.connection, "postgresql", {"schema": "pipecraft", "table": "activity_logs"}, {"limit": 1000, "offset": offset}
                    )
                    all_logs.extend(chunk)
                    offset += len(chunk)
                    if not chunk or offset >= total:
                        break
                events = [dict(r) for r in db.execute("SELECT at, action, run_id, agent, attempt, schedule_id FROM events ORDER BY seq ASC").fetchall()]
                return all_logs, events
        with self._open_local_ro_or_rw(readonly=True) as conn:
            all_logs = [dict(r) for r in conn.execute("SELECT * FROM activity_logs ORDER BY id ASC").fetchall()]
            events = [dict(r) for r in conn.execute("SELECT at, action, run_id, agent, attempt, schedule_id FROM events ORDER BY seq ASC").fetchall()]
            return all_logs, events

    def migrate_local_logs(self, cfg, password):
        if uses_builtin_ledger(cfg, private_mode=self._ledger.private_mode):
            raise ValueError("invalid_log_config")
        local_logs, local_events = self._read_local_rows_for_migration()
        candidates = []
        seen_legacy = set()
        for row in local_logs:
            entry = normalize_entry(row)
            candidates.append(entry)
            seen_legacy.add((entry["at"], entry["action"], entry["run_id"], entry["agent"], entry["schedule_id"]))
        for ev in local_events:
            key = (int(ev["at"]), ev["action"], ev.get("run_id"), ev.get("agent"), ev.get("schedule_id"))
            if key not in seen_legacy:
                seen_legacy.add(key)
                candidates.append(normalize_entry({
                    "at": int(ev["at"]),
                    "at_ms": int(ev["at"]) * 1000,
                    "level": "error" if ev["action"] in ("failed", "expired_failed") else ("warn" if ev["action"] in ("revoked", "expired_queued") else "info"),
                    "source": "legacy_events",
                    "category": category_for_action(ev["action"]),
                    "action": ev["action"],
                    "run_id": ev.get("run_id"),
                    "agent": ev.get("agent"),
                    "schedule_id": ev.get("schedule_id"),
                    "message": ev["action"].replace("_", " "),
                    "details": {"attempt": ev["attempt"]} if ev.get("attempt") is not None else None,
                }))

        conn = None
        try:
            conn, _ = _open_connection(cfg, password, ledger_path=self._ledger.path)
            backend = cfg["backend"]
            if backend == "sqlite":
                conn.execute("BEGIN IMMEDIATE")
            ensure_schema(conn, backend, cfg)
            qtable = _qualified_table(backend, cfg)
            dedup_sql = (
                f"SELECT {_col_ref(backend, 'at')}, at_ms, {_col_ref(backend, 'source')}, "
                f"{_col_ref(backend, 'action')}, run_id, agent, schedule_id FROM {qtable}"
            )
            if backend == "sqlite":
                existing_rows = conn.execute(dedup_sql).fetchall()
            else:
                cur = conn.cursor()
                cur.execute(dedup_sql)
                existing_rows = cur.fetchall()
                cur.close()
            existing_keys = {
                (int(r[0]), int(r[1]), r[2], r[3], r[4], r[5], r[6]) for r in existing_rows
            }
            existing_legacy = {
                (int(r[0]), r[3], r[4], r[5], r[6]) for r in existing_rows
            }
            to_insert = []
            skipped = 0
            for entry in candidates:
                full_key = (
                    entry["at"], entry["at_ms"], entry["source"],
                    entry["action"], entry["run_id"], entry["agent"], entry["schedule_id"],
                )
                legacy_key = (entry["at"], entry["action"], entry["run_id"], entry["agent"], entry["schedule_id"])
                if full_key in existing_keys or (entry["source"] == "legacy_events" and legacy_key in existing_legacy):
                    skipped += 1
                    continue
                existing_keys.add(full_key)
                existing_legacy.add(legacy_key)
                to_insert.append(entry)
            for i in range(0, len(to_insert), 200):
                insert_entries(conn, backend, cfg, to_insert[i:i + 200])
            total_target = count_entries(conn, backend, cfg)
            conn.commit()
            return {"migrated": len(to_insert), "skipped": skipped, "total_target": total_target}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def purge_logs(self, retention_days=None):
        cfg, stored_pw, _ = self.get_config_state()
        days = cfg["retention_days"] if retention_days is None else int(retention_days)
        if days <= 0:
            raise ValueError("invalid_retention")
        cutoff = int(time.time()) - days * 86400
        if uses_builtin_ledger(cfg, private_mode=self._ledger.private_mode):
            if self._ledger.private_mode:
                with self._open_local_ro_or_rw() as (db, _):
                    deleted = purge_older_than(
                        db.connection, "postgresql", {"schema": "pipecraft", "table": "activity_logs"}, cutoff
                    )
            else:
                with closing(sqlite3.connect(
                    self._ledger.path.resolve().as_uri() + "?mode=rw",
                    uri=True, timeout=5, isolation_level=None,
                )) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    deleted = purge_older_than(conn, "sqlite", {"table": "activity_logs"}, cutoff)
                    conn.commit()
            return {"deleted": deleted, "retention_days": days, "cutoff": cutoff}

        password = resolve_effective_password(cfg, stored_pw)
        conn = None
        try:
            conn, _ = _open_connection(cfg, password, ledger_path=self._ledger.path)
            if not _table_exists(conn, cfg["backend"], cfg):
                return {"deleted": 0, "retention_days": days, "cutoff": cutoff}
            if cfg["backend"] == "sqlite":
                conn.execute("BEGIN IMMEDIATE")
            deleted = purge_older_than(conn, cfg["backend"], cfg, cutoff)
            conn.commit()
            return {"deleted": deleted, "retention_days": days, "cutoff": cutoff}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def status(self):
        cfg, stored_pw, _ = self.get_config_state()
        local_count = self._count_local()
        is_builtin = uses_builtin_ledger(cfg, private_mode=self._ledger.private_mode)
        active_count = local_count if is_builtin else None
        healthy = True
        with self._lock:
            last_write_at = self._last_write_at
            last_error = self._last_error
            last_error_at = self._last_error_at
            fallback_count = self._fallback_count
        if not is_builtin:
            password = resolve_effective_password(cfg, stored_pw)
            conn = None
            try:
                conn, _ = _open_connection(cfg, password, ledger_path=self._ledger.path)
                active_count = count_entries(conn, cfg["backend"], cfg) if _table_exists(conn, cfg["backend"], cfg) else 0
                healthy = last_error is None or (last_write_at is not None and last_error_at is not None and last_write_at >= last_error_at)
            except Exception as exc:
                healthy = False
                scrub = (password,) if password else ()
                last_error = sanitize_text(str(exc), secrets_to_scrub=scrub, max_len=300) or "log_db_unavailable"
                last_error_at = last_error_at or int(time.time())
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        else:
            healthy = last_error is None
        return {
            "healthy": healthy,
            "last_write_at": last_write_at,
            "last_error": last_error,
            "last_error_at": last_error_at,
            "fallback_count": fallback_count,
            "local_count": local_count,
            "active_count": active_count,
            "drivers": available_drivers(),
        }

    def overview_summary(self):
        cfg, _, _ = self.get_config_state()
        with self._lock:
            last_error = self._last_error
            last_write_at = self._last_write_at
            last_error_at = self._last_error_at
            fallback_count = self._fallback_count
        healthy = last_error is None or (
            last_write_at is not None and last_error_at is not None and last_write_at >= last_error_at
        )
        return {
            "enabled": bool(cfg.get("enabled", True)),
            "log_everything": bool(cfg.get("log_everything", True)),
            "backend": cfg.get("backend", "sqlite"),
            "healthy": healthy,
            "fallback_count": fallback_count,
        }
