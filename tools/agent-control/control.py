#!/usr/bin/env python3
"""PipeCraft scheduler and mutually authenticated worker and release API."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import log_store


ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
FOLDER_SEG = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DEVICE = re.compile(r"con|aux|prn|nul|com[0-9]|lpt[0-9]")
DIGEST = re.compile("[a-f0-9]{64}")
VOLUME = re.compile("[a-f0-9]{32}")
TOKEN = re.compile(r"[!-~]{16,256}")
CODES = {"invalid_release", "invalid_input", "runner_error", "timeout",
         "validation_error", "storage_error", "unsupported", "missing_connection"}
SCOPE = ("tenant", "environment", "pool")
OS_NAMES = ("windows", "linux")
RUNTIMES = ("csv-v1", "db-v1")
METRIC_KEYS = {"cpu_pct_x10", "ram_used_mb", "ram_total_mb", "load_1m_x100", "cpu_cores"}
ARTIFACT_FILES = ("project.flow.json", "release.json", "approval.json", "connections.json")
MAX_ARTIFACT_FILE_BYTES = 2 * 1024 * 1024
LB_STRATEGIES = ("least_loaded", "round_robin", "weighted", "fifo")
MAX_TIME = 253402300799  # Last whole UTC second of year 9999.
ROLE_PERMISSIONS = (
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
)
DEFAULT_ROLES = (
    (
        "admin",
        "Administrator",
        "Full access to Control Center operations, user/role administration, and Studio config sync.",
        list(ROLE_PERMISSIONS),
    ),
    (
        "operator",
        "Operator",
        "Manage agents, pools, jobs, schedules, runs, releases, and Studio config sync.",
        [
            "overview:read",
            "runs:write",
            "jobs:write",
            "schedules:write",
            "artifacts:write",
            "agents:write",
            "studio:sync_read",
            "studio:sync_write",
        ],
    ),
    (
        "developer",
        "Studio Developer",
        "Sign in from PipeCraft Studio, sync configuration, publish releases, register jobs, and trigger runs.",
        [
            "overview:read",
            "runs:write",
            "jobs:write",
            "artifacts:write",
            "studio:sync_read",
            "studio:sync_write",
        ],
    ),
    (
        "viewer",
        "Viewer",
        "Read-only Control Center monitoring and read-only config pull in PipeCraft Studio.",
        ["overview:read", "studio:sync_read"],
    ),
)
USER_TOKEN_TTL_SECONDS = 7 * 86400
PASSWORD_ITERATIONS = 260_000
MAX_STUDIO_CONFIG_BYTES = 512 * 1024
DB_PROVIDERS = ("SQL Server", "PostgreSQL", "MySQL", "ODBC")
SAFE_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}")
ENV_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")

SCHEMA = """
CREATE TABLE agents (
    agent TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
    pool TEXT NOT NULL, auth TEXT NOT NULL, fingerprint TEXT UNIQUE NOT NULL,
    enabled INTEGER NOT NULL, volume TEXT UNIQUE, os TEXT, arch TEXT, runtime TEXT, binding TEXT,
    runtimes_json TEXT NOT NULL DEFAULT '["csv-v1"]',
    weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 1 AND 100),
    draining INTEGER NOT NULL DEFAULT 0 CHECK(draining IN (0, 1)),
    last_seen REAL,
    dispatched_count INTEGER NOT NULL DEFAULT 0,
    last_dispatched_seq INTEGER NOT NULL DEFAULT 0,
    cpu_pct_x10 INTEGER CHECK(cpu_pct_x10 IS NULL OR cpu_pct_x10 BETWEEN 0 AND 1000),
    ram_used_mb INTEGER CHECK(ram_used_mb IS NULL OR ram_used_mb >= 0),
    ram_total_mb INTEGER CHECK(ram_total_mb IS NULL OR ram_total_mb > 0),
    load_1m_x100 INTEGER CHECK(load_1m_x100 IS NULL OR load_1m_x100 >= 0),
    cpu_cores INTEGER CHECK(cpu_cores IS NULL OR cpu_cores BETWEEN 1 AND 4096),
    metrics_at REAL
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
    expires REAL, code TEXT, error_message TEXT,
    runtime TEXT NOT NULL DEFAULT 'csv-v1' CHECK(runtime IN ('csv-v1','db-v1')),
    UNIQUE(schedule_id,due),
    CHECK((state = 'running') = (expires IS NOT NULL)),
    CHECK((owner IS NULL) = (volume IS NULL))
);
CREATE UNIQUE INDEX one_active ON runs(owner) WHERE state IN ('running','committing');
CREATE INDEX due_runs ON runs(state,tenant,environment,pool,due);
CREATE INDEX leases ON runs(expires) WHERE state='running';
CREATE INDEX due_schedules ON schedules(enabled,next_due);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, run_id TEXT,
    agent TEXT, attempt INTEGER, schedule_id TEXT
);
CREATE TABLE artifacts (
    digest TEXT PRIMARY KEY,
    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
    name TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    rel_path TEXT NOT NULL DEFAULT '',
    output TEXT NOT NULL DEFAULT '',
    inputs_json TEXT NOT NULL DEFAULT '[]',
    db_bindings_json TEXT NOT NULL DEFAULT '[]',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    has_approval INTEGER NOT NULL DEFAULT 0 CHECK(has_approval IN (0, 1)),
    has_connections INTEGER NOT NULL DEFAULT 0 CHECK(has_connections IN (0, 1)),
    created_at INTEGER NOT NULL
);
CREATE TABLE roles (
    role_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    is_system INTEGER NOT NULL DEFAULT 0 CHECK(is_system IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    role_id TEXT NOT NULL REFERENCES roles(role_id),
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    tenant TEXT NOT NULL DEFAULT 'demo',
    environment TEXT NOT NULL DEFAULT 'qa',
    pool TEXT NOT NULL DEFAULT 'default',
    binding TEXT NOT NULL DEFAULT 'v1',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_login INTEGER
);
CREATE TABLE user_tokens (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT 'studio',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1))
);
CREATE INDEX user_tokens_user ON user_tokens(username, revoked);
CREATE TABLE studio_configs (
    scope_key TEXT PRIMARY KEY,
    version INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE TABLE system_settings (
    setting_key TEXT PRIMARY KEY,
    version INTEGER NOT NULL DEFAULT 1,
    value_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE TABLE system_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE TABLE activity_logs (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info','warn','error')),
    source TEXT NOT NULL DEFAULT 'control_center',
    category TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    actor TEXT,
    actor_role TEXT,
    method TEXT,
    path TEXT,
    status_code INTEGER,
    duration_ms INTEGER,
    client_ip TEXT,
    run_id TEXT,
    agent TEXT,
    schedule_id TEXT,
    resource TEXT,
    error_code TEXT,
    message TEXT,
    details_json TEXT
);
CREATE INDEX activity_logs_at ON activity_logs(at DESC, id DESC);
CREATE INDEX activity_logs_cat_at ON activity_logs(category, at DESC);
CREATE INDEX activity_logs_action_at ON activity_logs(action, at DESC);
CREATE INDEX activity_logs_actor_at ON activity_logs(actor, at DESC);
CREATE INDEX activity_logs_run ON activity_logs(run_id);
CREATE INDEX activity_logs_agent ON activity_logs(agent);
PRAGMA user_version = 12;
"""

# Only the PostgreSQL deployment accepts CI registrations. It never stores
# project bytes, input/output names, connection names, signatures or keys.
PRIVATE_SCHEMA = """
CREATE TABLE release_authorities (
    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
    PRIMARY KEY (tenant, environment, pool),
    UNIQUE (tenant, environment, pool, runtime)
);
CREATE TABLE release_catalog (
    tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
    release_id TEXT NOT NULL, digest TEXT NOT NULL, binding TEXT NOT NULL,
    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
    issued BIGINT NOT NULL, expires BIGINT NOT NULL, registered_at BIGINT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    PRIMARY KEY (tenant, environment, pool, binding, release_id),
    UNIQUE (tenant, environment, pool, binding, digest),
    CHECK (expires > issued),
    FOREIGN KEY (tenant, environment, pool, runtime)
        REFERENCES release_authorities (tenant, environment, pool, runtime)
);
ALTER TABLE agents ADD CHECK (auth='cert');
ALTER TABLE agents ADD FOREIGN KEY (tenant, environment, pool, runtime)
    REFERENCES release_authorities (tenant, environment, pool, runtime);
ALTER TABLE jobs ADD FOREIGN KEY (tenant, environment, pool, binding, digest)
    REFERENCES release_catalog (tenant, environment, pool, binding, digest);
ALTER TABLE schedules ADD FOREIGN KEY (tenant, environment, pool, binding, digest)
    REFERENCES release_catalog (tenant, environment, pool, binding, digest);
ALTER TABLE runs ADD FOREIGN KEY (tenant, environment, pool, binding, digest)
    REFERENCES release_catalog (tenant, environment, pool, binding, digest);
ALTER TABLE runs ADD FOREIGN KEY (tenant, environment, pool, runtime)
    REFERENCES release_authorities (tenant, environment, pool, runtime);
"""

MIGRATE_V1_TO_V2 = (
    "ALTER TABLE agents ADD COLUMN weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 1 AND 100)",
    "ALTER TABLE agents ADD COLUMN draining INTEGER NOT NULL DEFAULT 0 CHECK(draining IN (0, 1))",
    "ALTER TABLE agents ADD COLUMN last_seen REAL",
    "ALTER TABLE agents ADD COLUMN dispatched_count INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE agents ADD COLUMN last_dispatched_seq INTEGER NOT NULL DEFAULT 0",
    """CREATE TABLE IF NOT EXISTS pools (
        tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
        strategy TEXT NOT NULL DEFAULT 'least_loaded'
            CHECK(strategy IN ('least_loaded','round_robin','weighted','fifo')),
        grace_seconds INTEGER NOT NULL DEFAULT 5 CHECK(grace_seconds BETWEEN 0 AND 300),
        online_window_seconds INTEGER NOT NULL DEFAULT 30 CHECK(online_window_seconds BETWEEN 5 AND 600),
        PRIMARY KEY (tenant, environment, pool)
    )""",
    "PRAGMA user_version = 2",
)

MIGRATE_V2_TO_V3 = (
    """CREATE TABLE IF NOT EXISTS jobs (
        job_id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT NOT NULL,
        tenant TEXT NOT NULL, environment TEXT NOT NULL, pool TEXT NOT NULL,
        binding TEXT NOT NULL, os TEXT NOT NULL CHECK(os IN ('any','windows','linux')),
        description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
    )""",
    "PRAGMA user_version = 3",
)

MIGRATE_V3_TO_V4 = (
    """CREATE TABLE IF NOT EXISTS artifacts (
        digest TEXT PRIMARY KEY,
        runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
        name TEXT NOT NULL DEFAULT '',
        output TEXT NOT NULL DEFAULT '',
        inputs_json TEXT NOT NULL DEFAULT '[]',
        db_bindings_json TEXT NOT NULL DEFAULT '[]',
        size_bytes INTEGER NOT NULL DEFAULT 0,
        has_approval INTEGER NOT NULL DEFAULT 0 CHECK(has_approval IN (0, 1)),
        created_at INTEGER NOT NULL
    )""",
    "PRAGMA user_version = 4",
)

MIGRATE_V4_TO_V5 = (
    """ALTER TABLE agents ADD COLUMN runtimes_json TEXT NOT NULL DEFAULT '["csv-v1"]'""",
    """ALTER TABLE runs ADD COLUMN runtime TEXT NOT NULL DEFAULT 'csv-v1' CHECK(runtime IN ('csv-v1','db-v1'))""",
    "PRAGMA user_version = 5",
)

MIGRATE_V5_TO_V6 = (
    "ALTER TABLE artifacts ADD COLUMN has_connections INTEGER NOT NULL DEFAULT 0 CHECK(has_connections IN (0, 1))",
    "PRAGMA user_version = 6",
)

MIGRATE_V6_TO_V7 = (
    "ALTER TABLE artifacts ADD COLUMN version TEXT NOT NULL DEFAULT ''",
    "PRAGMA user_version = 7",
)

MIGRATE_V7_TO_V8 = (
    "ALTER TABLE artifacts ADD COLUMN rel_path TEXT NOT NULL DEFAULT ''",
    "PRAGMA user_version = 8",
)

MIGRATE_V8_TO_V9 = (
    "ALTER TABLE runs ADD COLUMN error_message TEXT",
    "PRAGMA user_version = 9",
)

MIGRATE_V9_TO_V10 = (
    """CREATE TABLE IF NOT EXISTS roles (
        role_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        permissions_json TEXT NOT NULL DEFAULT '[]',
        is_system INTEGER NOT NULL DEFAULT 0 CHECK(is_system IN (0, 1)),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        display_name TEXT NOT NULL DEFAULT '',
        email TEXT NOT NULL DEFAULT '',
        role_id TEXT NOT NULL REFERENCES roles(role_id),
        password_hash TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
        tenant TEXT NOT NULL DEFAULT 'demo',
        environment TEXT NOT NULL DEFAULT 'qa',
        pool TEXT NOT NULL DEFAULT 'default',
        binding TEXT NOT NULL DEFAULT 'v1',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        last_login INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS user_tokens (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        label TEXT NOT NULL DEFAULT 'studio',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_used_at INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1))
    )""",
    "CREATE INDEX IF NOT EXISTS user_tokens_user ON user_tokens(username, revoked)",
    """CREATE TABLE IF NOT EXISTS studio_configs (
        scope_key TEXT PRIMARY KEY,
        version INTEGER NOT NULL DEFAULT 1,
        config_json TEXT NOT NULL DEFAULT '{}',
        updated_by TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    )""",
    "PRAGMA user_version = 10",
)

MIGRATE_V10_TO_V11 = (
    "ALTER TABLE agents ADD COLUMN cpu_pct_x10 INTEGER CHECK(cpu_pct_x10 IS NULL OR cpu_pct_x10 BETWEEN 0 AND 1000)",
    "ALTER TABLE agents ADD COLUMN ram_used_mb INTEGER CHECK(ram_used_mb IS NULL OR ram_used_mb >= 0)",
    "ALTER TABLE agents ADD COLUMN ram_total_mb INTEGER CHECK(ram_total_mb IS NULL OR ram_total_mb > 0)",
    "ALTER TABLE agents ADD COLUMN load_1m_x100 INTEGER CHECK(load_1m_x100 IS NULL OR load_1m_x100 >= 0)",
    "ALTER TABLE agents ADD COLUMN cpu_cores INTEGER CHECK(cpu_cores IS NULL OR cpu_cores BETWEEN 1 AND 4096)",
    "ALTER TABLE agents ADD COLUMN metrics_at REAL",
    "PRAGMA user_version = 11",
)

MIGRATE_V11_TO_V12 = (
    """CREATE TABLE IF NOT EXISTS system_settings (
        setting_key TEXT PRIMARY KEY,
        version INTEGER NOT NULL DEFAULT 1,
        value_json TEXT NOT NULL DEFAULT '{}',
        updated_by TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS system_secrets (
        secret_key TEXT PRIMARY KEY,
        secret_value TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        at_ms INTEGER NOT NULL,
        level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info','warn','error')),
        source TEXT NOT NULL DEFAULT 'control_center',
        category TEXT NOT NULL DEFAULT 'system',
        action TEXT NOT NULL,
        actor TEXT,
        actor_role TEXT,
        method TEXT,
        path TEXT,
        status_code INTEGER,
        duration_ms INTEGER,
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
    f"UPDATE roles SET permissions_json='{json.dumps(list(ROLE_PERMISSIONS), separators=(',', ':'))}' WHERE role_id='admin' AND is_system=1",
    "PRAGMA user_version = 12",
)


def password_min_length():
    return 14 if os.environ.get("PIPECRAFT_PRODUCTION") == "1" else 8


def validate_password(password):
    minimum = password_min_length()
    check(isinstance(password, str) and minimum <= len(password) <= 128 and "\0" not in password,
          "invalid_password")
    return password


def hash_password(password):
    validate_password(password)
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password, encoded):
    if not isinstance(password, str) or not isinstance(encoded, str) or "\0" in password or len(password) > 128:
        return False
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    if iters < 10_000 or iters > 2_000_000 or len(salt) < 8 or len(expected) != 32:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(actual, expected)


def normalize_permissions(perms):
    check(isinstance(perms, list) and len(perms) <= len(ROLE_PERMISSIONS) * 2, "invalid_permissions")
    allowed = set(ROLE_PERMISSIONS)
    chosen = set()
    for item in perms:
        check(isinstance(item, str) and item in allowed, "invalid_permissions")
        chosen.add(item)
    return [p for p in ROLE_PERMISSIONS if p in chosen]


def parse_permissions(raw_json):
    try:
        values = json.loads(raw_json) if raw_json else []
    except (ValueError, TypeError):
        return []
    if not isinstance(values, list):
        return []
    chosen = {p for p in values if isinstance(p, str) and p in ROLE_PERMISSIONS}
    return [p for p in ROLE_PERMISSIONS if p in chosen]


def seed_default_roles(db, now):
    ts = int(now)
    for role_id, name, desc, perms in DEFAULT_ROLES:
        db.execute(
            """INSERT INTO roles(role_id,name,description,permissions_json,is_system,created_at,updated_at)
               VALUES(?,?,?,?,1,?,?) ON CONFLICT(role_id) DO NOTHING""",
            (role_id, name, desc, json.dumps(perms, separators=(",", ":")), ts, ts),
        )


def safe_role_row(row, user_count=0):
    return {
        "role_id": row["role_id"],
        "name": row["name"],
        "description": row["description"],
        "permissions": parse_permissions(row["permissions_json"]),
        "is_system": bool(row["is_system"]),
        "user_count": int(user_count),
        "created_at": int(row["created_at"]),
        "updated_at": int(row["updated_at"]),
    }


def safe_user_row(row, role_name="", permissions=None):
    return {
        "username": row["username"],
        "display_name": row["display_name"],
        "email": row["email"],
        "role_id": row["role_id"],
        "role_name": role_name or row["role_id"],
        "permissions": list(permissions) if permissions is not None else [],
        "enabled": bool(row["enabled"]),
        "tenant": row["tenant"],
        "environment": row["environment"],
        "pool": row["pool"],
        "binding": row["binding"],
        "created_at": int(row["created_at"]),
        "updated_at": int(row["updated_at"]),
        "last_login": int(row["last_login"]) if row["last_login"] is not None else None,
    }


def _check_safe_name(name, code="invalid_config"):
    check(isinstance(name, str), code)
    check(matches(SAFE_FILE_NAME, name) and ".." not in name
          and not name.endswith((" ", "."))
          and not DEVICE.fullmatch(name.split(".")[0].lower()), code)
    return name


def _check_conn_str(val, max_len=256):
    check(isinstance(val, str) and len(val) <= max_len
          and "\0" not in val and "\r" not in val and "\n" not in val, "invalid_config")
    return val


def validate_studio_config(cfg):
    check(isinstance(cfg, dict), "invalid_config")
    allowed_top = {"publish_defaults", "contexts", "connections", "preferences"}
    check(set(cfg.keys()).issubset(allowed_top), "invalid_config")
    raw_bytes = json.dumps(cfg, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    check(len(raw_bytes) <= MAX_STUDIO_CONFIG_BYTES, "too_large", 413)

    out = {}
    if "publish_defaults" in cfg:
        pd = cfg["publish_defaults"]
        check(isinstance(pd, dict), "invalid_config")
        allowed_pd = {
            "tenant", "environment", "pool", "binding", "os", "ttl_days",
            "enqueue_now", "pair_local_keys", "sync_local_db_bindings", "bundle_db_connections",
        }
        check(set(pd.keys()).issubset(allowed_pd), "invalid_config")
        norm_pd = {}
        for key in ("tenant", "environment", "pool", "binding"):
            if key in pd and pd[key] is not None:
                norm_pd[key] = identifier(pd[key])
        if "os" in pd and pd["os"] is not None:
            check(pd["os"] in ("any", *OS_NAMES), "invalid_os")
            norm_pd["os"] = pd["os"]
        if "ttl_days" in pd and pd["ttl_days"] is not None:
            norm_pd["ttl_days"] = number(pd["ttl_days"], 1, 365)
        for key in ("enqueue_now", "pair_local_keys", "sync_local_db_bindings", "bundle_db_connections"):
            if key in pd and pd[key] is not None:
                check(type(pd[key]) is bool, "invalid_config")
                norm_pd[key] = pd[key]
        out["publish_defaults"] = norm_pd

    if "contexts" in cfg:
        ctxs = cfg["contexts"]
        check(isinstance(ctxs, dict) and len(ctxs) <= 64, "invalid_config")
        norm_ctxs = {}
        for name, value in ctxs.items():
            _check_safe_name(name)
            check(isinstance(value, str) and len(value) <= 65536 and "\0" not in value, "invalid_config")
            norm_ctxs[name] = value
        out["contexts"] = norm_ctxs

    if "connections" in cfg:
        conns = cfg["connections"]
        check(isinstance(conns, list) and len(conns) <= 64, "invalid_config")
        secret_keys = ("password", "plain_password", "protectedPassword", "protected_password")
        allowed_conn = {
            "name", "provider", "driver", "host", "port", "database", "username",
            "password_env", "passwordEnv", "integrated_auth", "integratedAuth",
            "use_tls", "useTls", "extra", *secret_keys,
        }
        seen = set()
        norm_conns = []
        for item in conns:
            check(isinstance(item, dict), "invalid_config")
            check(set(item.keys()).issubset(allowed_conn), "invalid_config")
            for sk in secret_keys:
                if sk in item and item[sk] not in (None, ""):
                    raise Error(400, "secrets_not_allowed")
            name = _check_safe_name(item.get("name"))
            check(name.lower() not in seen, "invalid_config")
            seen.add(name.lower())
            provider = item.get("provider")
            check(provider in DB_PROVIDERS, "invalid_config")
            port = _check_conn_str(item.get("port", ""), 16).strip()
            if port:
                check(port.isdigit() and 1 <= int(port) <= 65535, "invalid_config")
            pw_env = _check_conn_str(item.get("password_env", item.get("passwordEnv", "")), 128).strip()
            if pw_env:
                check(matches(ENV_VAR_NAME, pw_env), "invalid_config")
            integrated = item.get("integrated_auth", item.get("integratedAuth", False))
            use_tls = item.get("use_tls", item.get("useTls", True))
            check(type(integrated) is bool and type(use_tls) is bool, "invalid_config")
            norm_conns.append({
                "name": name,
                "provider": provider,
                "driver": _check_conn_str(item.get("driver", ""), 256),
                "host": _check_conn_str(item.get("host", ""), 256),
                "port": port,
                "database": _check_conn_str(item.get("database", ""), 256),
                "username": _check_conn_str(item.get("username", ""), 256),
                "password_env": pw_env,
                "integrated_auth": integrated,
                "use_tls": use_tls,
                "extra": _check_conn_str(item.get("extra", ""), 512),
            })
        out["connections"] = norm_conns

    if "preferences" in cfg:
        prefs = cfg["preferences"]
        check(isinstance(prefs, dict), "invalid_config")
        allowed_prefs = {"dark_mode", "favorites", "saved_references"}
        check(set(prefs.keys()).issubset(allowed_prefs), "invalid_config")
        norm_prefs = {}
        if "dark_mode" in prefs and prefs["dark_mode"] is not None:
            check(type(prefs["dark_mode"]) is bool, "invalid_config")
            norm_prefs["dark_mode"] = prefs["dark_mode"]
        if "favorites" in prefs and prefs["favorites"] is not None:
            favs = prefs["favorites"]
            check(isinstance(favs, list) and len(favs) <= 128, "invalid_config")
            norm_prefs["favorites"] = [_check_conn_str(x, 64) for x in favs if _check_conn_str(x, 64).strip()]
        if "saved_references" in prefs and prefs["saved_references"] is not None:
            refs = prefs["saved_references"]
            check(isinstance(refs, list) and len(refs) <= 256, "invalid_config")
            norm_prefs["saved_references"] = [_check_conn_str(x, 128) for x in refs if _check_conn_str(x, 128).strip()]
        out["preferences"] = norm_prefs

    final_bytes = json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    check(len(final_bytes) <= MAX_STUDIO_CONFIG_BYTES, "too_large", 413)
    return out


def sanitize_error_message(raw):
    check(isinstance(raw, str) and len(raw) <= 2048 and "\x00" not in raw, "invalid_request")
    text = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    text = "".join(ch for ch in text if ch == "\n" or (ord(ch) >= 32 and ord(ch) != 127))
    text = re.sub(
        r"(?i)\b(password|pwd|secret|token)(\s*=\s*)(?:\{[^}\r\n]*\}|[^;\s\r\n]+)",
        r"\1\2[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", text)
    text = text.strip()
    if not text:
        return None
    if len(text) > 1024:
        text = text[:1021].rstrip() + "..."
    return text


def parse_runtimes(raw_json):
    try:
        values = json.loads(raw_json) if raw_json else ["csv-v1"]
    except (ValueError, TypeError):
        return ["csv-v1"]
    if not isinstance(values, list) or not values:
        return ["csv-v1"]
    valid = []
    for item in values:
        if isinstance(item, str) and item in RUNTIMES and item not in valid:
            valid.append(item)
    return valid or ["csv-v1"]


def normalize_runtimes(value):
    check(isinstance(value, list) and 1 <= len(value) <= 16, "invalid_runtimes")
    result = []
    for item in value:
        check(isinstance(item, str) and item in RUNTIMES, "unsupported", 409)
        if item not in result:
            result.append(item)
    return result


def artifacts_root(db_path):
    return Path(db_path).resolve().parent / "artifacts"


def _sanitize_segment(raw, fallback, *, allow_dot=False):
    text = (raw or "").strip().lower()
    out = []
    prev_sep = False
    for ch in text:
        if ch.isascii() and ch.isalnum():
            out.append(ch)
            prev_sep = False
        elif allow_dot and ch == ".":
            if out and out[-1] != ".":
                out.append(".")
                prev_sep = False
        elif ch == "_" and out and not prev_sep:
            out.append("_")
            prev_sep = True
        elif ch in ("-", " ", "/", "\\", ":", "(", ")", ".") and out and not prev_sep:
            out.append("-")
            prev_sep = True
    slug = "".join(out).strip("-_.")[:64].rstrip("-_.")
    if (
        not slug
        or ".." in slug
        or not (slug[0].isascii() and slug[0].isalnum())
        or DEVICE.fullmatch(slug.split(".")[0])
    ):
        return fallback
    return slug


def _valid_rel_path(rel_path):
    if not isinstance(rel_path, str):
        return False
    parts = rel_path.split("/")
    if len(parts) != 2:
        return False
    for part in parts:
        if not matches(FOLDER_SEG, part) or ".." in part or DEVICE.fullmatch(part.split(".")[0]):
            return False
    return True


def _allocate_artifact_rel_path(db, db_path, digest, label, version):
    existing = db.execute("SELECT rel_path FROM artifacts WHERE digest=?", (digest,)).fetchone()
    if existing and _valid_rel_path(existing["rel_path"]):
        return existing["rel_path"]
    project_slug = _sanitize_segment(label, f"project-{digest[:12]}", allow_dot=False)
    ver_clean = (version or "").strip()
    version_slug = _sanitize_segment(ver_clean, "unversioned", allow_dot=True) if ver_clean else "unversioned"
    root = artifacts_root(db_path)
    candidate = f"{project_slug}/{version_slug}"
    occupied_db = db.execute(
        "SELECT 1 FROM artifacts WHERE rel_path=? AND digest<>?", (candidate, digest)
    ).fetchone()
    target_dir = root / candidate
    proj_file = target_dir / "project.flow.json"
    occupied_disk = target_dir.exists() and not (
        proj_file.is_file() and hashlib.sha256(proj_file.read_bytes()).hexdigest() == digest
    )
    if occupied_db or occupied_disk:
        base = version_slug[:55].rstrip("-_.") or "v"
        candidate = f"{project_slug}/{base}-{digest[:8]}"
    check(_valid_rel_path(candidate), "invalid_artifact")
    return candidate


def _migrate_artifact_folders(db, db_path):
    rows = db.execute(
        "SELECT digest, name, version, rel_path FROM artifacts WHERE rel_path='' ORDER BY created_at ASC, digest ASC"
    ).fetchall()
    root = artifacts_root(db_path)
    for row in rows:
        rel_path = _allocate_artifact_rel_path(db, db_path, row["digest"], row["name"], row["version"])
        legacy_dir = root / row["digest"]
        target_dir = root / rel_path
        if legacy_dir.is_dir() and not target_dir.exists():
            target_dir.parent.mkdir(parents=True, exist_ok=True)
            os.replace(legacy_dir, target_dir)
        db.execute("UPDATE artifacts SET rel_path=? WHERE digest=?", (rel_path, row["digest"]))


def _write_atomic(path, data, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if mode is not None and os.name == "posix":
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def safe_artifact_row(row):
    keys = row.keys()
    rel_path = row["rel_path"] if "rel_path" in keys else ""
    parts = rel_path.split("/") if "/" in rel_path else ["", ""]
    return {
        "digest": row["digest"],
        "runtime": row["runtime"],
        "name": row["name"],
        "version": row["version"] if "version" in keys else "",
        "project_folder": parts[0],
        "version_folder": parts[1],
        "folder_path": rel_path,
        "output": row["output"],
        "inputs": json.loads(row["inputs_json"] or "[]"),
        "db_bindings": json.loads(row["db_bindings_json"] or "[]"),
        "size_bytes": row["size_bytes"],
        "has_approval": bool(row["has_approval"]),
        "has_connections": bool(row["has_connections"]) if "has_connections" in keys else False,
        "created_at": row["created_at"],
    }


def validate_and_store_artifact(db, db_path, now, project_bytes, release_bytes, approval_bytes=None, name="", connections_bytes=None, version=""):
    check(not getattr(db, "private_mode", False), "private_registry_required", 403)
    check(isinstance(project_bytes, (bytes, bytearray)) and 1 <= len(project_bytes) <= MAX_ARTIFACT_FILE_BYTES, "invalid_artifact")
    check(isinstance(release_bytes, (bytes, bytearray)) and 1 <= len(release_bytes) <= 128 * 1024, "invalid_artifact")
    if approval_bytes is not None:
        check(isinstance(approval_bytes, (bytes, bytearray)) and 1 <= len(approval_bytes) <= 128 * 1024, "invalid_artifact")
    if connections_bytes is not None:
        check(isinstance(connections_bytes, (bytes, bytearray)) and 1 <= len(connections_bytes) <= 256 * 1024, "invalid_artifact")
    digest = hashlib.sha256(project_bytes).hexdigest()
    check(matches(DIGEST, digest), "invalid_digest")
    try:
        rel_obj = json.loads(release_bytes.decode("utf-8"))
        proj_obj = json.loads(bytes(project_bytes).lstrip(b"\xef\xbb\xbf").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Error(400, "invalid_artifact")
    check(isinstance(rel_obj, dict) and isinstance(rel_obj.get("record"), dict), "invalid_artifact")
    rec = rel_obj["record"]
    check(rec.get("digest") == digest, "digest_mismatch")
    runtime = rec.get("runtime", "csv-v1")
    check(runtime in RUNTIMES, "invalid_runtime")
    inputs = rec.get("inputs", [])
    db_bindings = rec.get("db_bindings", [])
    output = rec.get("output", "")
    check(isinstance(inputs, list) and all(isinstance(x, str) and len(x) <= 120 for x in inputs), "invalid_artifact")
    check(isinstance(db_bindings, list) and all(isinstance(x, str) and len(x) <= 120 for x in db_bindings), "invalid_artifact")
    check(isinstance(output, str) and len(output) <= 120, "invalid_artifact")
    if approval_bytes is not None:
        try:
            app_obj = json.loads(approval_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Error(400, "invalid_artifact")
        check(isinstance(app_obj, dict) and isinstance(app_obj.get("record"), dict), "invalid_artifact")
        check(app_obj["record"].get("digest") == digest, "digest_mismatch")
    ver = (version or "").strip()
    check(len(ver) <= 32, "invalid_version")
    label = (name or (proj_obj.get("name") if isinstance(proj_obj, dict) else "") or digest[:12]).strip()
    if not name and ver and label.endswith(f" ({ver})") and label[:-len(f" ({ver})")].strip():
        label = label[:-len(f" ({ver})")].strip()
    check(1 <= len(label) <= 120, "invalid_name")

    expected_conn_sha = rec.get("connections_sha256")
    if expected_conn_sha is not None:
        check(matches(DIGEST, expected_conn_sha), "invalid_artifact")
    if connections_bytes is not None:
        try:
            conn_obj = json.loads(bytes(connections_bytes).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Error(400, "invalid_artifact")
        check(isinstance(conn_obj, dict), "invalid_artifact")
        check(expected_conn_sha is None or hashlib.sha256(connections_bytes).hexdigest() == expected_conn_sha,
              "connections_digest_mismatch")

    rel_path = _allocate_artifact_rel_path(db, db_path, digest, label, ver)
    bundle_dir = artifacts_root(db_path) / rel_path
    for fname, raw in (("project.flow.json", bytes(project_bytes)), ("release.json", bytes(release_bytes))):
        target = bundle_dir / fname
        if target.exists():
            check(target.read_bytes() == raw, "artifact_conflict", 409)
        else:
            _write_atomic(target, raw)
    has_connections = 0
    conn_target = bundle_dir / "connections.json"
    if connections_bytes is not None:
        if conn_target.exists():
            check(conn_target.read_bytes() == bytes(connections_bytes), "artifact_conflict", 409)
        else:
            _write_atomic(conn_target, bytes(connections_bytes), mode=0o600)
        has_connections = 1
    elif conn_target.exists():
        has_connections = 1
    elif expected_conn_sha is not None:
        raise Error(400, "missing_connections_bundle")
    has_approval = 0
    if approval_bytes is not None:
        _write_atomic(bundle_dir / "approval.json", bytes(approval_bytes))
        has_approval = 1
    elif (bundle_dir / "approval.json").exists():
        has_approval = 1

    size_bytes = (
        len(project_bytes)
        + len(release_bytes)
        + (len(approval_bytes) if approval_bytes else 0)
        + (len(connections_bytes) if connections_bytes else 0)
    )
    db.execute(
        """INSERT INTO artifacts(digest,runtime,name,version,rel_path,output,inputs_json,db_bindings_json,size_bytes,has_approval,has_connections,created_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(digest) DO UPDATE SET
           name=CASE WHEN excluded.name != '' THEN excluded.name ELSE artifacts.name END,
           version=CASE WHEN excluded.version != '' THEN excluded.version ELSE artifacts.version END,
           rel_path=CASE WHEN artifacts.rel_path != '' THEN artifacts.rel_path ELSE excluded.rel_path END,
           has_approval=MAX(artifacts.has_approval, excluded.has_approval),
           has_connections=MAX(artifacts.has_connections, excluded.has_connections),
           size_bytes=MAX(artifacts.size_bytes, excluded.size_bytes)""",
        (digest, runtime, label, ver, rel_path, output, json.dumps(inputs), json.dumps(db_bindings), size_bytes, has_approval, has_connections, int(now)),
    )
    event(db, now, "artifact_pushed")
    row = db.execute("SELECT * FROM artifacts WHERE digest=?", (digest,)).fetchone()
    return safe_artifact_row(row)


def read_artifact_file(db_path, digest, filename, rel_path=None):
    check(matches(DIGEST, digest), "invalid_digest")
    check(filename in ARTIFACT_FILES, "not_found", 404)
    root = artifacts_root(db_path).resolve()
    candidates = []
    if _valid_rel_path(rel_path):
        candidates.append(root / rel_path / filename)
    candidates.append(root / digest / filename)
    for candidate in candidates:
        path = candidate.resolve()
        if path.is_relative_to(root) and path.is_file():
            return path.read_bytes()
    raise Error(404, "not_found")


class Error(Exception):
    """Only fixed error codes leave the API. Never echo request or database values."""

    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)


def check(ok, code="invalid_request", status=400):
    if not ok:
        raise Error(status, code)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def identifier(value):
    check(matches(ID, value) and not DEVICE.fullmatch(value), "invalid_identifier")
    return value


def number(value, lo, hi):
    check(type(value) is int and lo <= value <= hi, "invalid_number")
    return value


def validate_metrics(raw):
    if not isinstance(raw, dict) or not raw or not set(raw).issubset(METRIC_KEYS):
        raise Error(400, "invalid_metrics")
    bounds = {
        "cpu_pct_x10": (0, 1000),
        "ram_used_mb": (0, 16_777_216),
        "ram_total_mb": (1, 16_777_216),
        "load_1m_x100": (0, 1_000_000),
        "cpu_cores": (1, 4096),
    }
    parsed = {}
    for key, (lo, hi) in bounds.items():
        if key not in raw or raw[key] is None:
            parsed[key] = None
        else:
            val = raw[key]
            if type(val) is not int or not (lo <= val <= hi):
                raise Error(400, "invalid_metrics")
            parsed[key] = val
    if (parsed["ram_used_mb"] is None) != (parsed["ram_total_mb"] is None):
        raise Error(400, "invalid_metrics")
    if parsed["ram_used_mb"] is not None and parsed["ram_used_mb"] > parsed["ram_total_mb"]:
        raise Error(400, "invalid_metrics")
    if all(v is None for v in parsed.values()):
        raise Error(400, "invalid_metrics")
    return parsed


def save_agent_metrics(db, now, agent, metrics):
    db.execute(
        """UPDATE agents SET
           cpu_pct_x10=COALESCE(?, cpu_pct_x10),
           ram_used_mb=COALESCE(?, ram_used_mb),
           ram_total_mb=COALESCE(?, ram_total_mb),
           load_1m_x100=COALESCE(?, load_1m_x100),
           cpu_cores=COALESCE(?, cpu_cores),
           metrics_at=?
           WHERE agent=?""",
        (
            metrics["cpu_pct_x10"],
            metrics["ram_used_mb"],
            metrics["ram_total_mb"],
            metrics["load_1m_x100"],
            metrics["cpu_cores"],
            now,
            agent,
        ),
    )


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


_AUDIT_LOCK = threading.Lock()
_AUDIT_ALLOWED_FIELDS = (
    "run_id", "agent", "actor", "actor_role", "digest", "role", "binding", "status", "error_code",
)
_AUDIT_SECRET_RE = re.compile(
    r"(?i)(?:\b(?:password|pwd|secret|token|cookie|csrf|dsn)\s*=|\bbearer\s+|postgres(?:ql)?://|-----BEGIN\s|\bpcu_)"
)


def _safe_audit_value(key, value):
    if value is None:
        return None
    if key == "status":
        return value if type(value) is int else None
    if not isinstance(value, str):
        return None
    text = value.replace("\r", "").replace("\n", "").replace("\0", "").strip()
    if not text or len(text) > 128 or _AUDIT_SECRET_RE.search(text):
        return None
    return text


def _write_audit_file(path_str, line):
    if os.path.islink(path_str):
        return
    if os.name == "posix":
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path_str, flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as stream:
            stream.write(line)
            stream.flush()
    else:
        with open(path_str, "a", encoding="utf-8") as stream:
            stream.write(line)
            stream.flush()


def emit_audit_event(component, action, *, at=None, level="info", **fields):
    emit_stdout = os.environ.get("PIPECRAFT_AUDIT_STDOUT") == "1"
    audit_path = os.environ.get("PIPECRAFT_AUDIT_LOG", "")
    if not emit_stdout and not audit_path:
        return
    record = {
        "audit": True,
        "component": str(component),
        "at": int(time.time() if at is None else at),
        "action": str(action),
        "level": level if level in ("info", "warn", "error") else "info",
    }
    for key in _AUDIT_ALLOWED_FIELDS:
        safe = _safe_audit_value(key, fields.get(key))
        if safe is not None:
            record[key] = safe
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
    with _AUDIT_LOCK:
        if emit_stdout:
            try:
                sys.stderr.write(line)
                sys.stderr.flush()
            except (OSError, ValueError):
                pass
        if audit_path:
            try:
                _write_audit_file(audit_path, line)
            except OSError:
                pass


def event(db, now, action, *, run=None, agent=None, schedule=None, details=None,
          message=None, level=None, error_code=None, resource=None, source=None):
    run_id = run["run_id"] if run else None
    ev_agent = run["owner"] if run else agent
    attempt = run["attempt"] if run else None
    sched_id = run["schedule_id"] if run else schedule
    db.execute("INSERT INTO events(at,action,run_id,agent,attempt,schedule_id) VALUES (?,?,?,?,?,?)",
               (int(now), action, run_id, ev_agent, attempt, sched_id))
    ctx = log_store.current_actor_context()
    if level is None:
        if action in ("failed", "expired_failed"):
            level = "error"
        elif action in ("revoked", "expired_queued", "ci_revoked", "release_revoked", "login_failed", "auth_denied"):
            level = "warn"
        else:
            level = "info"
    merged_details = dict(details) if isinstance(details, dict) else ({} if details is None else {"value": details})
    if attempt is not None and "attempt" not in merged_details:
        merged_details["attempt"] = attempt
    entry = log_store.normalize_entry({
        "at": int(now),
        "at_ms": int(float(now) * 1000),
        "level": level,
        "source": source or ctx.get("source") or "control_center",
        "category": log_store.category_for_action(action),
        "action": action,
        "actor": ctx.get("actor"),
        "actor_role": ctx.get("actor_role"),
        "client_ip": ctx.get("client_ip"),
        "run_id": run_id,
        "agent": ev_agent,
        "schedule_id": sched_id,
        "resource": resource or run_id or ev_agent or sched_id,
        "error_code": error_code,
        "message": message or action.replace("_", " "),
        "details": merged_details or None,
    })
    log_store.append_tx_entry(entry)
    emit_audit_event(
        "control",
        action,
        at=now,
        level=level,
        run_id=run_id,
        agent=ev_agent,
        actor=ctx.get("actor"),
        actor_role=ctx.get("actor_role"),
        error_code=error_code,
    )


def get_run(db, run_id):
    row = db.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
    check(row, "not_found", 404)
    return row


def resolve_runtime(db, digest, explicit=None):
    if explicit is not None:
        check(explicit in RUNTIMES, "invalid_runtime")
        return explicit
    row = db.execute("SELECT runtime FROM artifacts WHERE digest=?", (digest,)).fetchone()
    if row and row["runtime"] in RUNTIMES:
        return row["runtime"]
    return "csv-v1"


def catalog_entry(db, spec, now=None):
    if not getattr(db, "private_mode", False):
        return None
    row = db.execute("""SELECT * FROM release_catalog WHERE tenant=? AND environment=?
                        AND pool=? AND binding=? AND digest=?""",
                     tuple(spec[k] for k in (*SCOPE, "binding", "digest"))).fetchone()
    check(row, "unregistered_release", 409)
    if now is not None:
        check(row["enabled"] and row["issued"] <= now < row["expires"], "inactive_release", 409)
    return row


def catalog_rows(db):
    if getattr(db, "private_mode", False):
        return [dict(r) for r in db.execute(
            "SELECT * FROM release_catalog ORDER BY registered_at DESC, release_id"
        )]
    return [safe_artifact_row(r) for r in db.execute("SELECT * FROM artifacts ORDER BY created_at DESC, digest")]


def enqueue(db, now, run_id, spec, due, schedule_id=None, runtime=None):
    # Materialize scheduled occurrences even if approval lapsed. They remain
    # queued until a fresh approval is registered and cannot block other jobs.
    entry = catalog_entry(db, spec)
    if entry:
        resolved_runtime = entry["runtime"]
        check(runtime in (None, resolved_runtime), "runtime_mismatch", 409)
    else:
        resolved_runtime = resolve_runtime(db, spec["digest"], runtime)
    row = db.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
    if row:
        # A retry without an explicit due time keeps the first request's timestamp.
        check(all(row[k] == v for k, v in spec.items()) and row["schedule_id"] == schedule_id
              and row["runtime"] == resolved_runtime
              and (due is None or row["due"] == due), "run_id_conflict", 409)
        return row
    if entry and schedule_id is None:
        check(entry["enabled"] and entry["issued"] <= now < entry["expires"], "inactive_release", 409)
    db.execute("""INSERT INTO runs(run_id,tenant,environment,pool,digest,binding,os,due,
               schedule_id,state,runtime) VALUES (?,?,?,?,?,?,?,?,?,'queued',?)""",
               (run_id, *(spec[k] for k in SCOPE), spec["digest"], spec["binding"],
                spec["os"], int(now) if due is None else due, schedule_id, resolved_runtime))
    row = get_run(db, run_id)
    event(db, now, "enqueued", run=row)
    return row


def tick(db, now, max_attempts):
    # Materialize at most one missed occurrence per schedule per tick. The next
    # tick catches up the next occurrence, retaining each original UTC due time.
    for item in db.execute("""SELECT * FROM schedules WHERE enabled=1 AND next_due<=?
                              ORDER BY next_due,schedule_id LIMIT 128""", (now,)).fetchall():
        due = item["next_due"]
        schedule_id = item["schedule_id"]
        run_id = "sched_" + fingerprint(f"{schedule_id}/{due}".encode())[:40]
        spec = {k: item[k] for k in (*SCOPE, "digest", "binding", "os")}
        enqueue(db, now, run_id, spec, due, schedule_id)
        db.execute("UPDATE schedules SET next_due=next_due+every_seconds WHERE schedule_id=?",
                   (schedule_id,))
    for run in db.execute("SELECT * FROM runs WHERE state='running' AND expires<=?", (now,)).fetchall():
        # Pin even an expired attempt to the original identity and volume.
        state = "queued" if run["attempt"] < max_attempts else "failed"
        error_message = (
            f"Worker lease expired on attempt {run['attempt']} of {max_attempts}; requeued for retry."
            if state == "queued"
            else f"Worker lease expired after {run['attempt']} of {max_attempts} attempts."
        )
        db.execute("UPDATE runs SET expires=NULL, state=?, code='lease_expired', error_message=? WHERE run_id=?",
                   (state, error_message, run["run_id"]))
        event(db, now, "expired_" + state, run=run, error_code="lease_expired", message=error_message)


def _read_inventory(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        check(len(raw) <= 64 * 1024 * 1024, "inventory_too_large")
        obj = json.loads(raw, object_pairs_hook=unique_object, parse_float=reject_number,
                         parse_constant=reject_number)
    except (OSError, ValueError, RecursionError, Error):
        raise Error(400, "invalid_inventory") from None
    check(type(obj) is dict and set(obj) == {"agent", "volume", "authority_id", "records"}
          and matches(ID, obj["agent"]) and matches(VOLUME, obj["volume"])
          and matches(VOLUME, obj["authority_id"]) and type(obj["records"]) is list,
          "invalid_inventory")
    for item in obj["records"]:
        check(type(item) is dict and set(item) == {"run_id", "attempt", "binding", "digest", "runtime", "phase"}
              and matches(ID, item["run_id"]) and matches(ID, item["binding"])
              and matches(DIGEST, item["digest"]) and item["runtime"] in RUNTIMES
              and type(item["attempt"]) is int and 1 <= item["attempt"] <= 100
              and item["phase"] in ("prepared", "granted", "published"), "invalid_inventory")
    return obj


def _check_inventories(db, authority_id, inventories):
    # The ledger may have been restored to BEFORE a grant. Verify both
    # directions. A row absent from the backup must not erase local evidence.
    expected = {(r["agent"], r["volume"]) for r in db.execute(
        "SELECT agent, volume FROM agents WHERE volume IS NOT NULL")}
    reported = {(obj["agent"], obj["volume"]) for obj in inventories}
    check(reported == expected and len(reported) == len(inventories),
          "incomplete_volume_inventory", 409)
    evidence = {}
    for obj in inventories:
        check(obj["authority_id"] == authority_id, "stale_inventory", 409)
        for item in obj["records"]:
            check(item["run_id"] not in evidence, "conflicting_inventory", 409)
            evidence[item["run_id"]] = obj["agent"], obj["volume"], item
    for run in db.execute("""SELECT run_id,owner,volume,state,attempt,binding,digest,runtime
                             FROM runs WHERE owner IS NOT NULL"""):
        found = evidence.pop(run["run_id"], None)
        if found is None:
            check(run["state"] not in ("done", "committing"), "missing_publication_evidence", 409)
            continue
        agent, volume, item = found
        check((agent, volume) == (run["owner"], run["volume"])
              and all(item[k] == run[k] for k in ("attempt", "binding", "digest", "runtime")),
              "conflicting_inventory", 409)
        if run["state"] == "done":
            check(item["phase"] == "published", "missing_publication_evidence", 409)
        elif run["state"] != "committing":
            check(item["phase"] == "prepared", "grant_missing_from_backup", 409)
    check(not evidence, "run_missing_from_backup", 409)


class Ledger:
    """Each transition runs in a short, durable transaction under one writer lock."""

    def __init__(self, path, lease=60, attempts=3, clock=None):
        target = os.fspath(path)
        check(target and target != "@" and not target.startswith(("postgresql://", "postgres://")),
              "expected_database_file")
        self.private_mode = target.startswith("@")
        check(self.private_mode or (os.environ.get("PIPECRAFT_PRODUCTION", "0") == "0"
                                    and "PIPECRAFT_AUTHORITY_ID" not in os.environ),
              "postgres_required")
        self.dsn_file = Path(target[1:]) if self.private_mode else None
        self.path = None if self.private_mode else Path(target)
        self.lease = number(lease, 15, 3600)
        self.attempts = number(attempts, 1, 100)
        self.clock = clock if self.private_mode or clock is not None else time.time
        self.log_sink = log_store.LogSinkManager(self)

    @contextmanager
    def transaction(self, *, create=False, operation=None, previous=None):
        if self.private_mode:
            import postgres_ledger
            log_store.begin_tx_buffer()
            flush_entries = []
            try:
                with postgres_ledger.transaction(self.dsn_file, SCHEMA, PRIVATE_SCHEMA, create=create,
                                                 operation=operation, previous=previous) as (db, now):
                    ts = now if self.clock is None else self.clock()
                    if create:
                        seed_default_roles(db, ts)
                    # The shared database clock governs leases. Tests can inject
                    # a deterministic clock to exercise exact expiry boundaries.
                    yield db, ts
                    pending = log_store.peek_tx_buffer()
                    if pending:
                        flush_entries = self.log_sink.commit_in_tx_or_defer(db, pending, private_mode=True)
            except postgres_ledger.LedgerError as exc:
                raise Error(503, str(exc)) from None
            finally:
                log_store.pop_tx_buffer()
            if flush_entries:
                self.log_sink.write_batch_safe(flush_entries)
            return
        # Never silently start an empty authority after a missing mount or typo.
        if not create:
            check(self.path.is_file(), "missing_database", 503)
        log_store.begin_tx_buffer()
        flush_entries = []
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + ("?mode=rwc" if create else "?mode=rw"),
                                        uri=True, timeout=5, isolation_level=None)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0 and create:
                    check(not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone(),
                          "unexpected_database")
                    for statement in SCHEMA.strip().rstrip(";").split(";"):
                        db.execute(statement)
                    seed_default_roles(db, self.clock())
                else:
                    if version == 1:
                        for statement in MIGRATE_V1_TO_V2:
                            db.execute(statement)
                        version = 2
                    if version == 2:
                        for statement in MIGRATE_V2_TO_V3:
                            db.execute(statement)
                        version = 3
                    if version == 3:
                        for statement in MIGRATE_V3_TO_V4:
                            db.execute(statement)
                        version = 4
                    if version == 4:
                        for statement in MIGRATE_V4_TO_V5:
                            db.execute(statement)
                        version = 5
                    if version == 5:
                        for statement in MIGRATE_V5_TO_V6:
                            db.execute(statement)
                        version = 6
                    if version == 6:
                        for statement in MIGRATE_V6_TO_V7:
                            db.execute(statement)
                        version = 7
                    if version == 7:
                        for statement in MIGRATE_V7_TO_V8:
                            db.execute(statement)
                        _migrate_artifact_folders(db, self.path)
                        version = 8
                    if version == 8:
                        for statement in MIGRATE_V8_TO_V9:
                            db.execute(statement)
                        version = 9
                    if version == 9:
                        for statement in MIGRATE_V9_TO_V10:
                            db.execute(statement)
                        seed_default_roles(db, self.clock())
                        version = 10
                    if version == 10:
                        for statement in MIGRATE_V10_TO_V11:
                            db.execute(statement)
                        version = 11
                    if version == 11:
                        for statement in MIGRATE_V11_TO_V12:
                            db.execute(statement)
                        version = 12
                    check(version == 12, "unsupported_database", 503)
                yield db, self.clock()
                pending = log_store.peek_tx_buffer()
                if pending:
                    flush_entries = self.log_sink.commit_in_tx_or_defer(db, pending, private_mode=False)
                db.commit()
        finally:
            log_store.pop_tx_buffer()
        if flush_entries:
            self.log_sink.write_batch_safe(flush_entries)

    def allow_ci(self, scope, credential, runtime):
        check(self.private_mode and credential and runtime in RUNTIMES and len(scope) == 3)
        scope = tuple(identifier(k) for k in scope)
        fp = fingerprint(credential)
        with self.transaction(create=True) as (db, now):
            check(not db.execute("SELECT 1 FROM agents WHERE fingerprint=?", (fp,)).fetchone(),
                  "identity_in_use", 409)
            check(not db.execute("""SELECT 1 FROM release_authorities WHERE fingerprint=?
                                    AND NOT (tenant=? AND environment=? AND pool=?)""",
                                 (fp, *scope)).fetchone(), "identity_in_use", 409)
            # A pool cannot change its runtime, even across a CI cert rotation.
            result = db.execute("""INSERT INTO release_authorities
                (tenant,environment,pool,fingerprint,enabled,runtime) VALUES(?,?,?,?,1,?)
                ON CONFLICT(tenant,environment,pool) DO UPDATE SET fingerprint=excluded.fingerprint,
                enabled=1 WHERE release_authorities.runtime=excluded.runtime""", (*scope, fp, runtime))
            check(result.rowcount, "pool_runtime_conflict", 409)
            event(db, now, "ci_allowed")
            return {"runtime": runtime, "enabled": True}

    def register_release(self, credential, body):
        check(self.private_mode and credential, "forbidden", 403)
        with self.transaction() as (db, now):
            who = db.execute("SELECT * FROM release_authorities WHERE fingerprint=? AND enabled=1",
                             (fingerprint(credential),)).fetchone()
            check(who, "forbidden", 403)
            check(type(body) is dict and set(body) == {
                *SCOPE, "release_id", "digest", "binding", "runtime", "issued", "expires"
            }, "invalid_release")
            scope = tuple(who[k] for k in SCOPE)
            check(all(body[k] == who[k] for k in SCOPE), "forbidden", 403)
            check(body["runtime"] == who["runtime"], "pool_runtime_conflict", 409)
            rid, binding = identifier(body["release_id"]), identifier(body["binding"])
            digest = body["digest"]
            check(matches(DIGEST, digest), "invalid_digest")
            issued = number(body["issued"], 0, MAX_TIME)
            expires = number(body["expires"], 0, MAX_TIME)
            check(issued <= now < expires <= issued + 366 * 86400, "inactive_release", 409)
            # An ID is immutable across promotions. Only a newer approval for
            # the same digest and binding can extend the validity window.
            check(not db.execute("""SELECT 1 FROM release_catalog WHERE tenant=? AND release_id=?
                                    AND (digest<>? OR runtime<>?)""",
                                 (scope[0], rid, digest, who["runtime"])).fetchone(),
                  "release_id_conflict", 409)
            old = db.execute("""SELECT * FROM release_catalog WHERE tenant=? AND environment=?
                                AND pool=? AND binding=? AND digest=?""", (*scope, binding, digest)).fetchone()
            if old:
                check(old["release_id"] == rid and old["enabled"], "release_conflict", 409)
                if (issued, expires) == (old["issued"], old["expires"]):
                    return {"registered": True}
                check(issued > old["issued"], "stale_approval", 409)
                db.execute("""UPDATE release_catalog SET issued=?,expires=?,registered_at=?
                              WHERE tenant=? AND environment=? AND pool=? AND binding=? AND digest=?""",
                           (issued, expires, int(now), *scope, binding, digest))
            else:
                db.execute("""INSERT INTO release_catalog
                    (tenant,environment,pool,release_id,digest,binding,runtime,issued,expires,registered_at,enabled)
                    VALUES(?,?,?,?,?,?,?,?,?,?,1)""",
                           (*scope, rid, digest, binding, who["runtime"], issued, expires, int(now)))
            event(db, now, "release_registered")
            return {"registered": True}

    def allow(self, agent, scope, auth, credential, volume=None):
        identifier(agent)
        check(auth in {"cert", "token"})
        check(volume is None or matches(VOLUME, volume), "invalid_volume")
        check(len(scope) == 3)
        for val in scope:
            identifier(val)
        digest = fingerprint(credential)
        with self.transaction(create=True) as (db, now):
            if self.private_mode:
                check(auth == "cert", "mtls_required", 403)
                check(not db.execute("SELECT 1 FROM release_authorities WHERE fingerprint=?",
                                     (digest,)).fetchone(), "identity_in_use", 409)
            row = db.execute("SELECT * FROM agents WHERE agent=?", (agent,)).fetchone()
            if row:
                check(tuple(row[k] for k in SCOPE) == tuple(scope), "scope_conflict", 409)
                check(volume is None or row["volume"] in (None, volume), "volume_conflict", 409)
            check(not db.execute("""SELECT 1 FROM agents WHERE agent<>?
                                    AND (fingerprint=? OR volume=?)""",
                                 (agent, digest, volume)).fetchone(), "identity_in_use", 409)
            db.execute("""INSERT INTO agents(agent,tenant,environment,pool,auth,fingerprint,enabled,volume)
                          VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(agent) DO UPDATE SET
                          runtime=CASE WHEN agents.enabled=1 AND agents.auth=excluded.auth
                              AND agents.fingerprint=excluded.fingerprint THEN agents.runtime END,
                          auth=excluded.auth, fingerprint=excluded.fingerprint,enabled=1,
                          volume=coalesce(agents.volume,excluded.volume)""",
                       (agent, *scope, auth, digest, volume))
            event(db, now, "allowed", agent=agent)
            return {"agent": agent, "enabled": True}

    def admin(self, args):
        cmd = args.command
        with log_store.actor_context(actor="cli", actor_role="admin", source="cli", override=False):
            if cmd in ("init-ledger", "ready", "authority-status", "hold-dispatch", "resume-dispatch", "fence-restore"):
                return self._authority_command(args)
            return self._admin_inner(args, cmd)

    def _authority_command(self, args):
        check(self.private_mode, "postgres_required")
        cmd = args.command
        previous = getattr(args, "previous_authority", None)
        inventories = [_read_inventory(path) for path in getattr(args, "inventory", [])]
        with self.transaction(create=cmd == "init-ledger", operation=cmd, previous=previous) as (db, now):
            row = db.authority
            if cmd == "fence-restore":
                # Revocations made after a backup might have been lost.
                db.execute("DELETE FROM user_tokens")
                event(db, now, "restore_fenced", level="warn")
            elif cmd == "hold-dispatch" and not row["held"]:
                db.execute("UPDATE ledger_authority SET held=TRUE")
                row["held"] = True
                event(db, now, "dispatch_held", level="warn")
            elif cmd == "resume-dispatch":
                check(args.reconciled and row["held"], "dispatch_not_held", 409)
                if row["restore_pending"] or inventories:
                    _check_inventories(db, row["authority_id"], inventories)
                db.execute("UPDATE ledger_authority SET held=FALSE,restore_pending=FALSE")
                row.update(held=False, restore_pending=False)
                event(db, now, "dispatch_resumed", details={"verified_volumes": len(inventories)})
            result = {"ready": not row["held"], "production": row["authority_id"] is not None,
                      "restore_pending": row["restore_pending"]}
            if cmd == "authority-status":
                result["volumes"] = db.execute(
                    "SELECT agent,volume FROM agents WHERE volume IS NOT NULL ORDER BY agent").fetchall()
                result["active"] = db.execute(
                    """SELECT run_id,owner,volume,attempt,state FROM runs
                       WHERE state IN ('running','committing') ORDER BY run_id""").fetchall()
            return result

    def _admin_inner(self, args, cmd):
        operation = "inspect" if cmd in ("list", "show", "agents", "events", "schedules", "releases") else None
        with self.transaction(operation=operation) as (db, now):
            if cmd in ("revoke-ci", "revoke-release"):
                check(self.private_mode, "postgres_required")
                scope = tuple(identifier(getattr(args, k)) for k in SCOPE)
                if cmd == "revoke-ci":
                    result = db.execute("""UPDATE release_authorities SET enabled=0 WHERE tenant=?
                                           AND environment=? AND pool=?""", scope)
                else:
                    result = db.execute("""UPDATE release_catalog SET enabled=0 WHERE tenant=?
                        AND environment=? AND pool=? AND binding=? AND release_id=?""",
                        (*scope, identifier(args.binding), identifier(args.release_id)))
                check(result.rowcount, "not_found", 404)
                event(db, now, "ci_revoked" if cmd == "revoke-ci" else "release_revoked")
                return {"enabled": False}
            if cmd == "roles":
                counts = {r["role_id"]: r["n"] for r in db.execute(
                    "SELECT role_id, COUNT(*) AS n FROM users GROUP BY role_id"
                )}
                return [
                    safe_role_row(r, counts.get(r["role_id"], 0))
                    for r in db.execute("SELECT * FROM roles ORDER BY is_system DESC, role_id")
                ]
            if cmd == "create-role":
                role_id = identifier(args.role_id)
                name = args.name.strip()
                check(1 <= len(name) <= 80, "invalid_name")
                desc = (args.description or "").strip()
                check(len(desc) <= 300, "invalid_description")
                raw_perms = [p.strip() for p in (args.permissions or "").split(",") if p.strip()]
                perms = normalize_permissions(raw_perms)
                old = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
                if old:
                    check(not old["is_system"], "system_role_immutable", 409)
                    db.execute(
                        """UPDATE roles SET name=?, description=?, permissions_json=?, updated_at=?
                           WHERE role_id=?""",
                        (name, desc, json.dumps(perms, separators=(",", ":")), int(now), role_id),
                    )
                    event(db, now, "role_updated")
                else:
                    db.execute(
                        """INSERT INTO roles(role_id,name,description,permissions_json,is_system,created_at,updated_at)
                           VALUES(?,?,?,?,0,?,?)""",
                        (role_id, name, desc, json.dumps(perms, separators=(",", ":")), int(now), int(now)),
                    )
                    event(db, now, "role_created")
                count = db.execute("SELECT COUNT(*) AS n FROM users WHERE role_id=?", (role_id,)).fetchone()["n"]
                return safe_role_row(db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone(), count)
            if cmd == "delete-role":
                role_id = identifier(args.role_id)
                old = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
                check(old, "not_found", 404)
                check(not old["is_system"], "system_role_immutable", 409)
                in_use = db.execute("SELECT COUNT(*) AS n FROM users WHERE role_id=?", (role_id,)).fetchone()["n"]
                check(in_use == 0, "role_in_use", 409)
                db.execute("DELETE FROM roles WHERE role_id=?", (role_id,))
                event(db, now, "role_deleted")
                return {"role_id": role_id, "deleted": True}
            if cmd == "users":
                rows = db.execute(
                    """SELECT u.*, r.name AS role_name, r.permissions_json AS role_perms
                       FROM users u JOIN roles r ON r.role_id=u.role_id
                       ORDER BY u.username"""
                ).fetchall()
                return [
                    safe_user_row(r, role_name=r["role_name"], permissions=parse_permissions(r["role_perms"]))
                    for r in rows
                ]
            if cmd == "create-user":
                username = identifier(args.username)
                check(username != "operator", "reserved_username")
                role_id = identifier(args.role)
                role = db.execute("SELECT * FROM roles WHERE role_id=?", (role_id,)).fetchone()
                check(role, "unknown_role")
                display = (args.display_name or "").strip()
                check(len(display) <= 120, "invalid_name")
                email = (args.email or "").strip()
                check(len(email) <= 160 and "\r" not in email and "\n" not in email, "invalid_email")
                spec = {k: identifier(getattr(args, k)) for k in (*SCOPE, "binding")}
                password = args.password_file.read_bytes().decode("utf-8-sig").removesuffix("\n").removesuffix("\r")
                pw_hash = hash_password(password)
                check(not db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone(),
                      "user_exists", 409)
                db.execute(
                    """INSERT INTO users(username,display_name,email,role_id,password_hash,enabled,
                       tenant,environment,pool,binding,created_at,updated_at,last_login)
                       VALUES(?,?,?,?,?,1,?,?,?,?,?,?,NULL)""",
                    (username, display, email, role_id, pw_hash,
                     spec["tenant"], spec["environment"], spec["pool"], spec["binding"], int(now), int(now)),
                )
                event(db, now, "user_created")
                row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                return safe_user_row(row, role_name=role["name"], permissions=parse_permissions(role["permissions_json"]))
            if cmd == "delete-user":
                username = identifier(args.username)
                check(db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone(), "not_found", 404)
                db.execute("DELETE FROM studio_configs WHERE scope_key=?", (f"user:{username}",))
                db.execute("DELETE FROM users WHERE username=?", (username,))
                event(db, now, "user_deleted")
                return {"username": username, "deleted": True}
            if cmd == "revoke":
                agent = identifier(args.agent)
                check(db.execute("UPDATE agents SET enabled=0 WHERE agent=?", (agent,)).rowcount,
                      "unknown_agent", 404)
                event(db, now, "revoked", agent=agent)
                return {"agent": agent, "enabled": False}
            if cmd == "agents":
                rows = db.execute("""SELECT agent,tenant,environment,pool,enabled,
                                     volume,os,arch,runtime,binding,runtimes_json,weight,draining,
                                     last_seen,dispatched_count,last_dispatched_seq,
                                     cpu_pct_x10,ram_used_mb,ram_total_mb,load_1m_x100,cpu_cores,metrics_at
                                     FROM agents ORDER BY agent""").fetchall()
                result = []
                for r in rows:
                    item = dict(r)
                    item["runtimes"] = parse_runtimes(item.pop("runtimes_json"))
                    result.append(item)
                return result
            if cmd == "weight":
                agent = identifier(args.agent)
                w = number(args.weight, 1, 100)
                check(db.execute("UPDATE agents SET weight=? WHERE agent=?", (w, agent)).rowcount,
                      "unknown_agent", 404)
                event(db, now, "weight_updated", agent=agent, details={"weight": w})
                return {"agent": agent, "weight": w}
            if cmd in ("drain", "undrain"):
                agent = identifier(args.agent)
                draining = int(cmd == "drain")
                check(db.execute("UPDATE agents SET draining=? WHERE agent=?", (draining, agent)).rowcount,
                      "unknown_agent", 404)
                event(db, now, cmd, agent=agent)
                return {"agent": agent, "draining": bool(draining)}
            if cmd == "pool-policy":
                scope = tuple(identifier(getattr(args, k)) for k in SCOPE)
                check(args.strategy in LB_STRATEGIES, "invalid_strategy")
                grace = number(args.grace_seconds, 0, 300)
                online_win = number(args.online_window, 5, 600)
                db.execute("""INSERT INTO pools(tenant,environment,pool,strategy,grace_seconds,online_window_seconds)
                              VALUES(?,?,?,?,?,?) ON CONFLICT(tenant,environment,pool) DO UPDATE SET
                              strategy=excluded.strategy, grace_seconds=excluded.grace_seconds,
                              online_window_seconds=excluded.online_window_seconds""",
                           (*scope, args.strategy, grace, online_win))
                if args.reset_counters:
                    db.execute("""UPDATE agents SET dispatched_count=0, last_dispatched_seq=0
                                  WHERE tenant=? AND environment=? AND pool=?""", scope)
                event(db, now, "pool_policy", resource=f"{scope[0]}/{scope[1]}/{scope[2]}",
                      details={"scope": f"{scope[0]}/{scope[1]}/{scope[2]}", "strategy": args.strategy,
                               "grace_seconds": grace, "online_window_seconds": online_win})
                return {
                    "tenant": scope[0], "environment": scope[1], "pool": scope[2],
                    "strategy": args.strategy, "grace_seconds": grace,
                    "online_window_seconds": online_win,
                }
            if cmd == "pools":
                return [dict(r) for r in db.execute(
                    "SELECT * FROM pools ORDER BY tenant,environment,pool"
                )]
            if cmd == "register-job":
                job_id = identifier(args.job_id)
                name = args.name.strip()
                check(1 <= len(name) <= 120, "invalid_name")
                desc = (args.description or "").strip()
                check(len(desc) <= 400, "invalid_description")
                spec = {k: identifier(getattr(args, k)) for k in (*SCOPE, "binding")}
                check(matches(DIGEST, args.digest), "invalid_digest")
                check(args.os in ("any", *OS_NAMES), "invalid_os")
                catalog_entry(db, {**spec, "digest": args.digest}, now)
                db.execute("""INSERT INTO jobs(job_id,name,digest,tenant,environment,pool,binding,os,description,created_at)
                              VALUES(?,?,?,?,?,?,?,?,?,?)
                              ON CONFLICT(job_id) DO UPDATE SET
                              name=excluded.name, digest=excluded.digest, tenant=excluded.tenant,
                              environment=excluded.environment, pool=excluded.pool,
                              binding=excluded.binding, os=excluded.os, description=excluded.description""",
                           (job_id, name, args.digest, spec["tenant"], spec["environment"], spec["pool"],
                            spec["binding"], args.os, desc, int(now)))
                event(db, now, "job_registered")
                return dict(db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone())
            if cmd == "jobs":
                return [dict(r) for r in db.execute("SELECT * FROM jobs ORDER BY name, job_id")]
            if cmd in ("artifacts", "releases"):
                return catalog_rows(db)
            if cmd == "push-artifact":
                check(not self.private_mode, "private_registry_required", 403)
                if args.stdin:
                    raw = sys.stdin.buffer.read(4 * 1024 * 1024 + 1)
                    check(len(raw) <= 4 * 1024 * 1024, "too_large", 413)
                    payload = json.loads(raw.decode("utf-8"))
                    check(isinstance(payload, dict), "invalid_artifact")
                    proj = payload.get("project_flow_json")
                    rel = payload.get("release_json")
                    app = payload.get("approval_json")
                    conns = payload.get("connections_json")
                    name = args.name or payload.get("name", "")
                    ver = args.version or payload.get("version", "")
                    check(isinstance(proj, str) and isinstance(rel, str), "invalid_artifact")
                    check(app is None or isinstance(app, str), "invalid_artifact")
                    check(conns is None or isinstance(conns, str), "invalid_artifact")
                    check(isinstance(ver, str), "invalid_version")
                    return validate_and_store_artifact(
                        db, self.path, now, proj.encode("utf-8"), rel.encode("utf-8"),
                        app.encode("utf-8") if app is not None else None, name=name,
                        connections_bytes=conns.encode("utf-8") if conns is not None else None,
                        version=ver,
                    )
                check(args.source, "invalid_artifact")
                src = Path(args.source)
                check(src.is_dir(), "invalid_artifact")
                proj_path = src / "project.flow.json"
                rel_path = src / "release.json"
                app_path = src / "approval.json"
                conn_path = src / "connections.json"
                check(proj_path.is_file() and rel_path.is_file(), "invalid_artifact")
                app_bytes = app_path.read_bytes() if app_path.is_file() else None
                conn_bytes = conn_path.read_bytes() if conn_path.is_file() else None
                return validate_and_store_artifact(
                    db, self.path, now, proj_path.read_bytes(), rel_path.read_bytes(), app_bytes,
                    name=args.name or "", connections_bytes=conn_bytes, version=args.version or "",
                )
            if cmd in ("enqueue", "schedule"):
                spec = {k: identifier(getattr(args, k)) for k in (*SCOPE, "binding")}
                check(matches(DIGEST, args.digest), "invalid_digest")
                spec.update(digest=args.digest, os=args.os)
                due = None if args.due is None else number(args.due, 0, MAX_TIME)
                if cmd == "enqueue":
                    run_id = identifier(args.run_id)
                    check(not run_id.startswith("sched_"), "reserved_run_id")
                    return dict(enqueue(db, now, run_id, spec, due, runtime=args.runtime))
                schedule_id = identifier(args.schedule_id)
                catalog_entry(db, spec, now)
                interval = number(args.every_seconds, 1, MAX_TIME)
                old = db.execute("SELECT * FROM schedules WHERE schedule_id=?", (schedule_id,)).fetchone()
                if old:
                    check(all(old[k] == v for k, v in spec.items()) and old["every_seconds"] == interval
                          and (due is None or old["first_due"] == due), "schedule_conflict", 409)
                    return dict(old)
                due = int(now) if due is None else due
                db.execute("""INSERT INTO schedules(schedule_id,tenant,environment,pool,digest,
                             binding,os,first_due,next_due,every_seconds,enabled)
                             VALUES(?,?,?,?,?,?,?,?,?,?,1)""",
                           (schedule_id, *(spec[k] for k in SCOPE), args.digest, args.binding,
                            args.os, due, due, interval))
                event(db, now, "scheduled", schedule=schedule_id)
                return dict(db.execute("SELECT * FROM schedules WHERE schedule_id=?", (schedule_id,)).fetchone())
            if cmd in ("pause", "resume"):
                sid = identifier(args.schedule_id)
                check(db.execute("UPDATE schedules SET enabled=? WHERE schedule_id=?",
                                 (int(cmd == "resume"), sid)).rowcount, "unknown_schedule", 404)
                event(db, now, cmd, schedule=sid)
                return {"schedule_id": sid, "enabled": cmd == "resume"}
            if cmd == "schedules":
                return [dict(r) for r in db.execute("SELECT * FROM schedules ORDER BY schedule_id")]
            if cmd == "events":
                return [dict(r) for r in db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?",
                                                     (number(args.limit, 1, 10000),))]
            if cmd == "list":
                return [dict(r) for r in db.execute("SELECT * FROM runs ORDER BY due DESC, rowid DESC LIMIT ?",
                                                    (number(args.limit, 1, 10000),))]
            run_id = identifier(args.run_id)
            old = get_run(db, run_id)
            if cmd == "show":
                return dict(old)
            check(cmd == "cancel")
            if old["state"] in ("queued", "running"):
                db.execute("UPDATE runs SET state='cancelled', expires=NULL, code=NULL, error_message=NULL WHERE run_id=?",
                           (run_id,))
                event(db, now, "cancelled", run=old)
            return dict(get_run(db, run_id))

    def tick(self):
        with log_store.actor_context(actor="scheduler", actor_role="system", source="scheduler"):
            with self.transaction() as (db, now):
                tick(db, now, self.attempts)

    def request(self, agent, auth, credential, method, path, body):
        """Authenticate inside the transition so live revocation covers renewals and permits."""
        identifier(agent)
        check(type(body) is dict)
        with log_store.actor_context(actor=agent, actor_role="agent", source="control_api"):
            with self.transaction() as (db, now):
                who = db.execute("SELECT * FROM agents WHERE agent=? AND enabled=1", (agent,)).fetchone()
                check(who and who["auth"] == auth and hmac.compare_digest(
                    who["fingerprint"], fingerprint(credential)), "forbidden", 403)
                db.execute("UPDATE agents SET last_seen=? WHERE agent=?", (now, agent))
                if method == "POST" and path == "/agents/register":
                    required_keys = {*SCOPE, "volume", "os", "arch", "runtime", "binding"}
                    check(required_keys.issubset(body) and set(body).issubset(required_keys | {"runtimes", "metrics"}))
                    metrics = validate_metrics(body["metrics"]) if "metrics" in body else None
                    check(all(who[k] == body[k] for k in SCOPE), "forbidden", 403)
                    check(body["os"] in OS_NAMES and body["arch"] == "x86_64"
                          and body["runtime"] in RUNTIMES, "unsupported", 409)
                    runtimes = normalize_runtimes(body["runtimes"]) if "runtimes" in body else ["csv-v1"]
                    check(body["runtime"] in runtimes, "unsupported", 409)
                    if self.private_mode:
                        pool = db.execute("""SELECT runtime FROM release_authorities
                                           WHERE tenant=? AND environment=? AND pool=?""",
                                          tuple(who[k] for k in SCOPE)).fetchone()
                        check(pool and runtimes == [pool["runtime"]], "pool_runtime_conflict", 409)
                    runtimes_json = json.dumps(runtimes, separators=(",", ":"))
                    volume = body["volume"]
                    check(matches(VOLUME, volume))
                    check(who["volume"] in (None, volume) and who["os"] in (None, body["os"]),
                          "host_mismatch", 409)
                    check(not db.execute("SELECT 1 FROM agents WHERE volume=? AND agent<>?",
                                         (volume, agent)).fetchone(), "host_mismatch", 409)
                    binding = identifier(body["binding"])
                    if binding != who["binding"]:
                        # A retry must still be eligible on the originally selected volume.
                        busy = db.execute("""SELECT 1 FROM runs WHERE owner=?
                                             AND state IN ('queued','running','committing') LIMIT 1""",
                                          (agent,)).fetchone()
                        check(not busy, "binding_in_use", 409)
                    old_runtimes = parse_runtimes(who["runtimes_json"])
                    if runtimes != old_runtimes and who["runtime"] is not None:
                        active_runtimes = [
                            r["runtime"] for r in db.execute(
                                """SELECT DISTINCT runtime FROM runs WHERE owner=?
                                   AND state IN ('queued','running','committing')""",
                                (agent,),
                            ).fetchall()
                        ]
                        check(all(rt in runtimes for rt in active_runtimes), "runtime_in_use", 409)
                    if who["runtime"] is None or binding != who["binding"] or runtimes != old_runtimes:
                        db.execute("""UPDATE agents SET volume=?, os=?, arch=?, runtime=?, binding=?, runtimes_json=?
                                      WHERE agent=?""",
                                   (volume, body["os"], body["arch"], body["runtime"], binding, runtimes_json, agent))
                        event(db, now, "registered", agent=agent,
                              details={"os": body["os"], "arch": body["arch"], "binding": binding, "runtimes": runtimes})
                    if metrics is not None:
                        save_agent_metrics(db, now, agent, metrics)
                    return {}
                check(who["runtime"] is not None, "register_first", 409)
                if method == "GET" and path.startswith("/artifacts/"):
                    check(not self.private_mode, "not_found", 404)
                    parts = path.split("/")
                    check(len(parts) == 4, "not_found", 404)
                    check(matches(DIGEST, parts[2]), "invalid_digest")
                    art = db.execute("SELECT rel_path FROM artifacts WHERE digest=?", (parts[2],)).fetchone()
                    return ("__raw__", read_artifact_file(self.path, parts[2], parts[3], rel_path=art["rel_path"] if art else None))
                if method == "POST" and path == "/runs/claim":
                    check(set(body).issubset({"metrics"}))
                    if "metrics" in body:
                        save_agent_metrics(db, now, agent, validate_metrics(body["metrics"]))
                    tick(db, now, self.attempts)
                    return self.claim(db, now, who)
                match = re.fullmatch(r"/runs/([a-z0-9_-]{1,64})(?:/(permit|renew|finish))?", path)
                check(match is not None, "not_found", 404)
                run_id, action = match.groups()
                check((action is None and method == "GET") or (action and method == "POST"),
                      "wrong_method", 405)
                if action is None:
                    check(not body)
                    tick(db, now, self.attempts)
                row = get_run(db, run_id)
                check((row["owner"], row["volume"]) == (agent, who["volume"]) and
                      all(row[k] == who[k] for k in SCOPE), "not_found", 404)
                if action is None:
                    return {"state": row["state"], "attempt": row["attempt"]}
                return self.transition(db, now, row, action, body)

    def _pool_policy(self, db, who):
        row = db.execute(
            """SELECT strategy, grace_seconds, online_window_seconds FROM pools
               WHERE tenant=? AND environment=? AND pool=?""",
            (*(who[k] for k in SCOPE),),
        ).fetchone()
        if row:
            return row["strategy"], row["grace_seconds"], row["online_window_seconds"]
        return "least_loaded", 5, 30

    def _should_yield(self, db, now, who, run_os, run_due, run_runtime="csv-v1"):
        strategy, grace, online_win = self._pool_policy(db, who)
        if strategy == "fifo":
            return False
        # Anti-starvation / failover: once a job has waited past grace_seconds,
        # any healthy eligible worker claims it immediately even if a peer looked lighter.
        if now - run_due >= grace:
            return False
        cutoff = now - online_win
        peers = db.execute(
            """SELECT a.agent, a.weight, a.dispatched_count, a.last_dispatched_seq, a.runtimes_json
               FROM agents a
               WHERE a.agent<>? AND a.enabled=1 AND a.draining=0 AND a.runtime IS NOT NULL
                 AND a.tenant=? AND a.environment=? AND a.pool=? AND a.binding=?
                 AND (?='any' OR a.os=?)
                 AND a.last_seen IS NOT NULL AND a.last_seen>=?
                 AND NOT EXISTS (
                     SELECT 1 FROM runs r WHERE r.owner=a.agent AND r.state IN ('running','committing')
                 )""",
            (who["agent"], *(who[k] for k in SCOPE), who["binding"], run_os, run_os, cutoff),
        ).fetchall()
        if not peers:
            return False
        my_count = who["dispatched_count"]
        my_weight = who["weight"]
        my_seq = who["last_dispatched_seq"]
        for peer in peers:
            if run_runtime not in parse_runtimes(peer["runtimes_json"]):
                continue
            p_count = peer["dispatched_count"]
            p_weight = peer["weight"]
            p_seq = peer["last_dispatched_seq"]
            if strategy == "round_robin":
                if p_seq < my_seq:
                    return True
            elif strategy == "weighted":
                # Exact rational comparison: p_count / p_weight < my_count / my_weight
                lhs = p_count * my_weight
                rhs = my_count * p_weight
                if lhs < rhs or (lhs == rhs and p_seq < my_seq):
                    return True
            else:  # least_loaded
                if p_count < my_count or (p_count == my_count and p_seq < my_seq):
                    return True
        return False

    def claim(self, db, now, who):
        if db.execute("SELECT 1 FROM runs WHERE owner=? AND state IN ('running','committing')",
                      (who["agent"],)).fetchone():
            return None
        my_runtimes = parse_runtimes(who["runtimes_json"])
        rt_placeholders = ",".join("?" for _ in my_runtimes)
        approved, validity = "", ()
        if self.private_mode:
            approved = """AND EXISTS (SELECT 1 FROM release_catalog c
                WHERE c.tenant=runs.tenant AND c.environment=runs.environment AND c.pool=runs.pool
                  AND c.binding=runs.binding AND c.digest=runs.digest AND c.runtime=runs.runtime
                  AND c.enabled=1 AND c.issued<=? AND c.expires>?)"""
            validity = (now, now)
        # Priority 1: Always claim an expired retry pinned to this exact agent & volume,
        # even when draining, so crash-recovery invariants are never broken.
        row = db.execute(f"""SELECT run_id, os, due, owner, runtime FROM runs WHERE state='queued'
                             AND tenant=? AND environment=? AND pool=? AND binding=? AND os IN ('any',?)
                             AND runtime IN ({rt_placeholders})
                             AND due<=? AND owner=? AND volume=? {approved}
                             ORDER BY due,rowid LIMIT 1""",
                         (*(who[k] for k in SCOPE), who["binding"], who["os"], *my_runtimes, now,
                          who["agent"], who["volume"], *validity)).fetchone()
        if row is None:
            if who["draining"]:
                return None
            # Priority 2: Load-balanced unassigned work.
            candidates = db.execute(f"""SELECT run_id, os, due, owner, runtime FROM runs WHERE state='queued'
                                        AND tenant=? AND environment=? AND pool=? AND binding=? AND os IN ('any',?)
                                        AND runtime IN ({rt_placeholders})
                                        AND due<=? AND owner IS NULL {approved}
                                        ORDER BY due,rowid LIMIT 16""",
                                    (*(who[k] for k in SCOPE), who["binding"], who["os"], *my_runtimes,
                                     now, *validity)).fetchall()
            for candidate in candidates:
                if not self._should_yield(db, now, who, candidate["os"], candidate["due"], candidate["runtime"]):
                    row = candidate
                    break
        if row is None:
            return None
        if row["owner"] is None:
            next_seq = db.execute(
                "SELECT COALESCE(MAX(last_dispatched_seq), 0) + 1 AS next_seq FROM agents"
            ).fetchone()["next_seq"]
            db.execute(
                "UPDATE agents SET dispatched_count=dispatched_count+1, last_dispatched_seq=? WHERE agent=?",
                (next_seq, who["agent"]),
            )
        db.execute("""UPDATE runs SET state='running', owner=?, volume=?, attempt=attempt+1,
                      expires=?, code=NULL, error_message=NULL WHERE run_id=?""",
                   (who["agent"], who["volume"], now + self.lease, row["run_id"]))
        run = get_run(db, row["run_id"])
        event(db, now, "claimed", run=run)
        return {"run_id": run["run_id"], "attempt": run["attempt"], "digest": run["digest"],
                "binding": run["binding"], "runtime": run["runtime"], "lease_seconds": self.lease}

    def transition(self, db, now, row, action, body):
        state, run_id = row["state"], row["run_id"]
        attempt = number(body.get("attempt"), 1, 100)
        check(row["attempt"] == attempt, "stale_attempt", 409)
        active = state == "running" and row["expires"] > now
        error_message = None
        if action in ("renew", "permit"):
            if action == "renew":
                check({"attempt"}.issubset(body) and set(body).issubset({"attempt", "metrics"}))
                metrics = validate_metrics(body["metrics"]) if "metrics" in body else None
                check(active, "lease_lost", 409)
                db.execute("UPDATE runs SET expires=? WHERE run_id=?", (now + self.lease, run_id))
                if metrics is not None:
                    save_agent_metrics(db, now, row["owner"], metrics)
                return {"state": "running"}
            check(set(body) == {"attempt"})
            if state == "committing":
                return {"state": state}
            check(active, "lease_lost", 409)
            catalog_entry(db, row, now)
            # No expiration path out of committing. Reconcile uncertain publication on the same disk.
            target, code = "committing", None
        else:
            target = body.get("state")
            code = body.get("code")
            if target == "done":
                check(set(body) == {"attempt", "state"})
                check(state in ("committing", "done"), "permit_required", 409)
            else:
                check(target == "failed"
                      and {"attempt", "state", "code"}.issubset(body)
                      and set(body).issubset({"attempt", "state", "code", "message"})
                      and isinstance(code, str) and code in CODES)
                check(not self.private_mode or "message" not in body, "fixed_error_code_required")
                if "message" in body and body["message"] is not None:
                    error_message = sanitize_error_message(body["message"])
                check(active or (state == "failed" and row["code"] == code), "invalid_transition", 409)
            if state == target:
                return {"state": target}
        db.execute("UPDATE runs SET state=?,expires=NULL,code=?,error_message=? WHERE run_id=?",
                   (target, code, error_message, run_id))
        event(db, now, target, run=row, error_code=code, message=error_message)
        return {"state": target}


def unique_object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs))
    return obj


def reject_number(value):
    raise ValueError("only integers supported")


class Handler(BaseHTTPRequestHandler):
    """One small request per connection. Never log the URL, headers or body."""

    def log_message(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": "invalid_request"})

    def reply(self, status, obj=None):
        self.close_connection = True
        data = b"" if obj is None else json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response_only(status)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        if obj is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data and self.command != "HEAD":
            self.wfile.write(data)

    def single(self, name, default=None):
        values = self.headers.get_all(name, [])
        check(len(values) <= 1)
        return values[0] if values else default

    def dispatch(self):
        check(self.request_version in ("HTTP/1.0", "HTTP/1.1"))
        check(self.requestline.split()[1] == self.path)
        check(self.single("Transfer-Encoding") is None and self.single("Content-Encoding") is None)
        length = self.single("Content-Length", "0")
        check(re.fullmatch("[0-9]{1,10}", length))
        size = int(length)
        check(size <= 4096, "too_large", 413)
        # Drain the bounded body before responding to avoid a TCP reset when a
        # client sends headers and body in separate TLS records.
        raw = self.rfile.read(size)
        check(len(raw) == size)
        authorization = self.single("Authorization", "")
        if self.server.tls is None:
            check(authorization.startswith("Bearer ") and matches(TOKEN, authorization[7:]),
                  "forbidden", 403)
            auth, credential = "token", authorization[7:].encode("ascii")
        else:
            check(not authorization, "forbidden", 403)
            auth, credential = "cert", self.connection.getpeercert(binary_form=True)
            check(credential, "forbidden", 403)
        body = {}
        if self.command == "POST":
            ctype = self.single("Content-Type", "").split(";")[0].strip().lower()
            check(ctype == "application/json", "expected_json", 415)
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                              parse_constant=reject_number, parse_float=reject_number)
        else:
            check(size == 0)
        if self.command == "POST" and self.path == "/releases":
            check(auth == "cert" and self.single("X-PipeCraft-Agent") is None, "forbidden", 403)
            return self.server.ledger.register_release(credential, body)
        agent = identifier(self.single("X-PipeCraft-Agent"))
        return self.server.ledger.request(agent, auth, credential, self.command, self.path, body)

    def _safe_agent_route(self, raw_path):
        if raw_path in ("/agents/register", "/runs/claim", "/releases"):
            return raw_path, None
        match = re.fullmatch(r"/runs/([a-z0-9_-]{1,64})(?:/(permit|renew|finish))?", raw_path or "")
        if match:
            rid, action = match.groups()
            return (f"/runs/:id/{action}" if action else "/runs/:id"), rid
        art_match = re.fullmatch(
            r"/artifacts/[a-f0-9]{64}/(project\.flow\.json|release\.json|approval\.json|connections\.json)",
            raw_path or "",
        )
        if art_match:
            return f"/artifacts/:digest/{art_match.group(1)}", None
        return "/invalid", None

    def _record_agent_http(self, agent_id, safe_path, run_id, status_code, error_code, client_ip, t0):
        try:
            duration_ms = int((time.monotonic() - t0) * 1000)
            self.server.ledger.log_sink.record_agent_http(
                agent=agent_id,
                method=self.command,
                path=safe_path,
                status_code=status_code,
                duration_ms=duration_ms,
                client_ip=client_ip,
                error_code=error_code,
                run_id=run_id,
            )
        except Exception:
            pass

    def do_POST(self):
        t0 = time.monotonic()
        agent_headers = self.headers.get_all("X-PipeCraft-Agent", [])
        raw_agent = agent_headers[0] if len(agent_headers) == 1 else None
        agent_id = raw_agent if matches(ID, raw_agent) and not DEVICE.fullmatch(raw_agent) else None
        safe_path, run_id = self._safe_agent_route(self.path)
        client_ip = self.client_address[0] if self.client_address else None
        try:
            with log_store.actor_context(actor=agent_id, actor_role="agent", client_ip=client_ip, source="control_api"):
                result = self.dispatch()
        except Error as exc:
            self._record_agent_http(agent_id, safe_path, run_id, exc.status, exc.code, client_ip, t0)
            self.reply(exc.status, {"error": exc.code})
        except (ValueError, RecursionError):
            self._record_agent_http(agent_id, safe_path, run_id, 400, "invalid_request", client_ip, t0)
            self.send_error(400)
        except (OSError, sqlite3.Error):
            self._record_agent_http(agent_id, safe_path, run_id, 503, "unavailable", client_ip, t0)
            self.reply(503, {"error": "unavailable"})
        else:
            if isinstance(result, tuple) and len(result) == 2 and result[0] == "__raw__":
                self._record_agent_http(agent_id, safe_path, run_id, 200, None, client_ip, t0)
                data = result[1]
                self.close_connection = True
                self.send_response_only(200)
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            else:
                status_code = 204 if result is None else 200
                self._record_agent_http(agent_id, safe_path, run_id, status_code, None, client_ip, t0)
                self.reply(status_code, result)

    do_GET = do_POST


class Server(ThreadingHTTPServer):
    # Bound concurrent sockets and do TLS handshakes on worker threads.
    allow_reuse_address = os.name == "posix"

    def __init__(self, address, ledger, tls=None):
        check(not ledger.private_mode or tls is not None, "mtls_required")
        check(tls is not None or address[0] == "127.0.0.1", "loopback_required")
        self.ledger = ledger
        self.tls = tls
        self.slots = threading.BoundedSemaphore(32)
        self.next_tick = 0
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(10)
        if self.tls is None:
            super().finish_request(request, client_address)
        else:
            with self.tls.wrap_socket(request, server_side=True) as client:
                super().finish_request(client, client_address)

    def handle_error(self, request, client_address):
        # A bad TLS handshake or a closed client socket must not leak a traceback.
        if not isinstance(sys.exc_info()[1], OSError):
            print("request failed", file=sys.stderr)

    def service_actions(self):
        if time.monotonic() >= self.next_tick:
            self.next_tick = time.monotonic() + 1
            try:
                self.ledger.tick()
            except (Error, OSError, sqlite3.Error):
                print("scheduler unavailable", file=sys.stderr)


def _check_cert_not_expired(cert_path):
    openssl = shutil.which("openssl") or "openssl"
    try:
        res = subprocess.run(
            [openssl, "x509", "-in", str(cert_path), "-noout", "-checkend", "0"],
            capture_output=True,
            timeout=3,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class CertExpiryCache:
    """Cache openssl expiry checks for 5 seconds keyed by certificate file mtime."""

    def __init__(self, cert_path, ttl_seconds=5.0, clock=time.monotonic):
        self.cert_path = Path(cert_path) if cert_path else None
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._cached = None

    def is_valid(self):
        if self.cert_path is None:
            return True
        try:
            mtime_ns = self.cert_path.stat().st_mtime_ns
        except OSError:
            return False
        now = self.clock()
        with self._lock:
            if (
                self._cached is not None
                and self._cached[0] == mtime_ns
                and (now - self._cached[1]) < self.ttl_seconds
            ):
                return self._cached[2]
        valid = _check_cert_not_expired(self.cert_path)
        with self._lock:
            self._cached = (mtime_ns, now, valid)
        return valid


class ReadinessHandler(BaseHTTPRequestHandler):
    """Minimal HTTP readiness listener serving ONLY GET /ready without leaking details."""

    def log_message(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"ready": False})

    def _reply(self, status, obj):
        self.close_connection = True
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response_only(status)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path != "/ready":
            self._reply(404, {"ready": False})
            return
        try:
            ready = bool(self.server.check_ready())
        except Exception:
            ready = False
        if ready:
            self._reply(200, {"ready": True})
        else:
            self._reply(503, {"ready": False})

    def _reject_method(self):
        self._reply(405, {"ready": False})

    do_POST = _reject_method
    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_HEAD = _reject_method


class ReadinessServer(ThreadingHTTPServer):
    allow_reuse_address = os.name == "posix"
    daemon_threads = True

    def __init__(self, address, ledger, cert_path=None):
        self.ledger = ledger
        self.cert_cache = CertExpiryCache(cert_path)
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, ReadinessHandler)

    def check_ready(self):
        if not self.cert_cache.is_valid():
            return False
        with self.ledger.transaction(operation=None):
            return True

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(3)
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        pass


def tls_context(args):
    if args.dev_loopback:
        check(args.host == "127.0.0.1", "loopback_required")
        check(not (args.cert or args.key or args.ca), "conflicting_transport_options")
        return None
    check(args.cert and args.key and args.ca, "mtls_required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=args.ca)
    context.load_cert_chain(args.cert, args.key)
    return context


def parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--db", required=True, help="@path to a PostgreSQL DSN file or a local SQLite filename")
    commands = cli.add_subparsers(dest="command", required=True)

    def command(name):
        return commands.add_parser(name, allow_abbrev=False)

    def scope(cmd):
        for key, default in zip(SCOPE, ("demo", "qa", "default")):
            cmd.add_argument("--" + key, default=default)

    for name in ("init-ledger", "ready", "authority-status", "hold-dispatch"):
        command(name)
    command("fence-restore").add_argument("--previous-authority", required=True)
    resume = command("resume-dispatch")
    resume.add_argument("--reconciled", action="store_true", required=True,
                        help="confirm that storage, journals, users and credentials have been reconciled")
    resume.add_argument("--inventory", action="append", default=[], type=Path,
                        help="worker evidence JSON, repeat for every pinned volume after restore")
    allow = command("allow")
    allow.add_argument("--agent", required=True)
    allow.add_argument("--volume", help="optional 32 lowercase hex volume ID to pre-pin")
    scope(allow)
    credentials = allow.add_mutually_exclusive_group(required=True)
    credentials.add_argument("--client-cert", type=Path, help="agent's public PEM leaf certificate")
    credentials.add_argument("--token-file", type=Path, help="loopback development only")
    ci = command("allow-ci")
    scope(ci)
    ci.add_argument("--client-cert", type=Path, required=True)
    ci.add_argument("--runtime", choices=RUNTIMES, required=True)
    scope(command("revoke-ci"))
    command("releases")
    revoke = command("revoke-release")
    scope(revoke)
    revoke.add_argument("--binding", default="v1")
    revoke.add_argument("--release-id", required=True)
    command("revoke").add_argument("--agent", required=True)
    command("roles")
    cr = command("create-role")
    cr.add_argument("--role-id", required=True)
    cr.add_argument("--name", required=True)
    cr.add_argument("--description", default="")
    cr.add_argument("--permissions", required=True, help="comma-separated permission list")
    command("delete-role").add_argument("--role-id", required=True)
    command("users")
    cu = command("create-user")
    cu.add_argument("--username", required=True)
    cu.add_argument("--role", required=True)
    cu.add_argument("--display-name", default="")
    cu.add_argument("--email", default="")
    cu.add_argument("--binding", default="v1")
    cu.add_argument("--password-file", type=Path, required=True)
    scope(cu)
    command("delete-user").add_argument("--username", required=True)
    command("agents")
    wcmd = command("weight")
    wcmd.add_argument("--agent", required=True)
    wcmd.add_argument("--weight", type=int, required=True, help="load-balancing weight 1..100")
    command("drain").add_argument("--agent", required=True)
    command("undrain").add_argument("--agent", required=True)
    pcmd = command("pool-policy")
    scope(pcmd)
    pcmd.add_argument("--strategy", choices=LB_STRATEGIES, default="least_loaded")
    pcmd.add_argument("--grace-seconds", type=int, default=5)
    pcmd.add_argument("--online-window", type=int, default=30)
    pcmd.add_argument("--reset-counters", action="store_true")
    command("pools")
    jcmd = command("register-job")
    jcmd.add_argument("--job-id", required=True)
    jcmd.add_argument("--name", required=True)
    jcmd.add_argument("--digest", required=True)
    jcmd.add_argument("--binding", default="v1")
    jcmd.add_argument("--os", choices=("any", *OS_NAMES), default="any")
    jcmd.add_argument("--description", default="")
    scope(jcmd)
    command("jobs")
    command("artifacts")
    pcmd = command("push-artifact")
    psrc = pcmd.add_mutually_exclusive_group(required=True)
    psrc.add_argument("--from", dest="source", help="directory containing project.flow.json, release.json, and optional approval.json")
    psrc.add_argument("--stdin", action="store_true", help="read JSON payload from stdin")
    pcmd.add_argument("--name", default="")
    pcmd.add_argument("--version", default="")
    for name in ("enqueue", "schedule"):
        cmd = command(name)
        scope(cmd)
        cmd.add_argument("--digest", required=True)
        cmd.add_argument("--binding", default="v1")
        cmd.add_argument("--os", choices=("any", *OS_NAMES), default="any")
        cmd.add_argument("--due", type=int, help="UTC Unix second, defaults to now")
        if name == "enqueue":
            cmd.add_argument("--run-id", required=True)
            cmd.add_argument("--runtime", choices=RUNTIMES, default=None,
                             help="override runtime (defaults to artifact metadata or csv-v1)")
        else:
            cmd.add_argument("--schedule-id", required=True)
            cmd.add_argument("--every-seconds", type=int, required=True)
    for name in ("pause", "resume"):
        command(name).add_argument("--schedule-id", required=True)
    command("schedules")
    for name in ("list", "events"):
        command(name).add_argument("--limit", type=int, default=100)
    for name in ("show", "cancel"):
        command(name).add_argument("--run-id", required=True)
    serve = command("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=9443)
    serve.add_argument("--lease-seconds", type=int, default=60)
    serve.add_argument("--max-attempts", type=int, default=3)
    serve.add_argument("--cert")
    serve.add_argument("--key")
    serve.add_argument("--ca")
    serve.add_argument("--health-host", default="127.0.0.1")
    serve.add_argument("--health-port", type=int, default=None)
    serve.add_argument("--dev-loopback", action="store_true",
                       help="allow test tokens over HTTP on 127.0.0.1 only")
    return cli


def serve_http(server):
    """Drain accepted requests before exit when a container or service stops."""
    if threading.current_thread() is not threading.main_thread():
        return server.serve_forever()
    server.daemon_threads = False
    old_handler = signal.getsignal(signal.SIGTERM)

    def stop(_signum, _frame):
        # shutdown() must run on a thread other than the serving thread.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    finally:
        signal.signal(signal.SIGTERM, old_handler)


def execute(args):
    if args.command == "serve":
        ledger = Ledger(args.db, args.lease_seconds, args.max_attempts)
        tls = tls_context(args)
        check(not ledger.private_mode or tls is not None, "mtls_required")
        address = (args.host, number(args.port, 1, 65535))
        health_port = None if args.health_port is None else number(args.health_port, 1, 65535)
        ledger.tick()
        health_server = None
        health_thread = None
        if health_port is not None:
            health_server = ReadinessServer((args.health_host, health_port), ledger, cert_path=args.cert)
            health_thread = threading.Thread(target=health_server.serve_forever, daemon=True)
            health_thread.start()
        try:
            with Server(address, ledger, tls) as server:
                scheme = "https" if tls else "http"
                print(f"listening on {scheme}://{args.host}:{args.port}", file=sys.stderr, flush=True)
                serve_http(server)
        finally:
            if health_server is not None:
                health_server.shutdown()
                health_server.server_close()
            if health_thread is not None:
                health_thread.join(timeout=5)
    elif args.command in ("allow", "allow-ci"):
        scope = tuple(getattr(args, key) for key in SCOPE)
        if args.client_cert:
            auth = "cert"
            pem = args.client_cert.read_text(encoding="utf-8-sig").strip()
            check(pem.count("-----BEGIN CERTIFICATE-----") == 1, "expected_one_certificate")
            # Decode X.509 before rotating a working identity. PEM decoding alone
            # accepts arbitrary base64 inside the certificate delimiters.
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_verify_locations(cadata=pem)
            credential = ssl.PEM_cert_to_DER_cert(pem)
            if args.command == "allow-ci":
                return Ledger(args.db).allow_ci(scope, credential, args.runtime)
        else:
            auth = "token"
            token = args.token_file.read_bytes().decode("utf-8-sig").removesuffix("\n").removesuffix("\r")
            check(matches(TOKEN, token), "invalid_token")
            credential = token.encode("ascii")
        return Ledger(args.db).allow(args.agent, scope, auth, credential, args.volume)
    else:
        return Ledger(args.db).admin(args)


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "posix":
        os.umask(0o077)
    args = parser().parse_args()
    try:
        result = execute(args)
        if result is not None:
            print(json.dumps(result, separators=(",", ":"), ensure_ascii=False))
        return 0
    except KeyboardInterrupt:
        return 130
    except Error as exc:
        print(json.dumps({"error": exc.code}), file=sys.stderr)
    except (OSError, ValueError, sqlite3.Error):
        print('{"error":"unavailable_or_invalid_file"}', file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

