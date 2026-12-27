#!/usr/bin/env python3
"""PipeCraft Private Registry: immutable signed-release store with role-separated mTLS.

Implements the Private registry node from the PipeCraft Enterprise architecture:
  - CI (`ci`):         POST /releases/<digest> (immutable write-once bundle publish)
  - Approver (`approver`): GET signed files to review, PUT /releases/<digest>/approval.json
  - Agent (`agent`):   GET approved signed files by digest for its enrolled scope & binding

The registry holds no signing private keys and never exposes unapproved bundles to
agents. Cryptographic verification of both Ed25519 signatures (release + approval)
is enforced locally by pipecraft-agent against its configured trust roots.
"""

import argparse
from contextlib import closing, contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import ssl
import stat
import sys
import tempfile
import threading
import time


ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
DEVICE = re.compile(r"con|aux|prn|nul|com[0-9]|lpt[0-9]")
DIGEST = re.compile(r"[a-f0-9]{64}")
SIGNATURE = re.compile(r"[a-f0-9]{128}")
TOKEN = re.compile(r"[!-~]{16,256}")
ROLES = ("ci", "approver", "agent")
RUNTIMES = ("csv-v1", "db-v1")
RELEASE_FILES = ("project.flow.json", "release.json", "connections.json")
ALL_FILES = ("project.flow.json", "release.json", "connections.json", "approval.json")
MAX_PROJECT_BYTES = 2 * 1024 * 1024
MAX_META_BYTES = 64 * 1024
MAX_CONNECTIONS_BYTES = 256 * 1024
MAX_PUBLISH_BODY = 4 * 1024 * 1024
MAX_TTL_SECONDS = 366 * 86400
MAX_TIME = 253402300799

SCHEMA = """
CREATE TABLE principals (
    principal TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('ci','approver','agent')),
    tenant TEXT NOT NULL,
    environment TEXT NOT NULL,
    pool TEXT NOT NULL,
    binding TEXT,
    auth TEXT NOT NULL CHECK(auth IN ('cert','token')),
    fingerprint TEXT UNIQUE NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    created_at INTEGER NOT NULL,
    CHECK((role = 'agent') = (binding IS NOT NULL))
);
CREATE TABLE releases (
    digest TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    environment TEXT NOT NULL,
    pool TEXT NOT NULL,
    runtime TEXT NOT NULL CHECK(runtime IN ('csv-v1','db-v1')),
    has_connections INTEGER NOT NULL CHECK(has_connections IN (0,1)),
    project_size INTEGER NOT NULL CHECK(project_size > 0),
    published_by TEXT NOT NULL,
    published_at INTEGER NOT NULL
);
CREATE TABLE approvals (
    digest TEXT NOT NULL REFERENCES releases(digest),
    tenant TEXT NOT NULL,
    environment TEXT NOT NULL,
    pool TEXT NOT NULL,
    binding TEXT NOT NULL,
    issued INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    PRIMARY KEY (digest, tenant, environment, pool, binding),
    CHECK(expires > issued)
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    action TEXT NOT NULL,
    principal TEXT,
    role TEXT,
    digest TEXT,
    binding TEXT
);
CREATE INDEX releases_scope ON releases(tenant, environment, pool, published_at DESC);
PRAGMA user_version = 1;
"""


class Error(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


def check(ok, code="invalid_request", status=400):
    if not ok:
        raise Error(status, code)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def identifier(value, code="invalid_id"):
    check(matches(ID, value) and not DEVICE.fullmatch(value), code)
    return value


def digest_id(value):
    check(matches(DIGEST, value), "invalid_digest")
    return value


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        check(key not in obj, "duplicate_key")
        obj[key] = value
    return obj


def reject_number(value):
    raise ValueError("only integers supported")


def parse_strict_json(raw):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_number,
            parse_float=reject_number,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Error(400, "invalid_json")


def read_token(path):
    raw = Path(path).read_bytes()
    check(len(raw) <= 261, "invalid_token")
    text = raw.decode("utf-8-sig").rstrip("\r\n")
    check(matches(TOKEN, text), "invalid_token")
    return text.encode("ascii")


def cert_der_from_pem(path):
    text = Path(path).read_text(encoding="ascii")
    pem = text.strip()
    check(
        pem.startswith("-----BEGIN CERTIFICATE-----")
        and pem.count("-----BEGIN CERTIFICATE-----") == 1,
        "invalid_certificate",
    )
    return ssl.PEM_cert_to_DER_cert(pem)


def ensure_no_symlink(path):
    if os.path.islink(path):
        raise Error(400, "invalid_path")


def sync_dir(path):
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def mkdir_private(path):
    ensure_no_symlink(path)
    path.mkdir(parents=True, exist_ok=True)
    ensure_no_symlink(path)
    if os.name == "posix":
        try:
            path.chmod(0o700)
        except OSError:
            pass


def write_immutable_file(target, data):
    ensure_no_symlink(target.parent)
    ensure_no_symlink(target)
    if target.exists():
        check(target.is_file(), "storage_error", 500)
        check(target.read_bytes() == data, "release_conflict", 409)
        return False
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            tmp_path.chmod(0o600)
        try:
            os.link(tmp_path, target)
            tmp_path.unlink()
        except FileExistsError:
            tmp_path.unlink(missing_ok=True)
            check(target.read_bytes() == data, "release_conflict", 409)
            return False
        # No replacing rename fallback. If exclusive creation isn't supported
        # by the filesystem, reject the release.
        sync_dir(target.parent)
        return True
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def write_atomic_replace(target, data):
    ensure_no_symlink(target.parent)
    ensure_no_symlink(target)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            tmp_path.chmod(0o600)
        os.replace(tmp_path, target)
        sync_dir(target.parent)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def validate_release_bundle(digest, project_bytes, release_bytes, connections_bytes):
    digest_id(digest)
    check(1 <= len(project_bytes) <= MAX_PROJECT_BYTES, "invalid_project_size")
    check(1 <= len(release_bytes) <= MAX_META_BYTES, "invalid_release_size")
    check(sha256_hex(project_bytes) == digest, "digest_mismatch")

    proj_obj = parse_strict_json(project_bytes)
    check(isinstance(proj_obj, dict), "invalid_project")

    rel_obj = parse_strict_json(release_bytes)
    check(
        isinstance(rel_obj, dict)
        and set(rel_obj.keys()) == {"record", "signature"}
        and matches(SIGNATURE, rel_obj["signature"])
        and isinstance(rel_obj["record"], dict),
        "invalid_release_manifest",
    )
    record = rel_obj["record"]
    check(record.get("digest") == digest, "manifest_digest_mismatch")
    runtime = record.get("runtime")
    check(runtime in RUNTIMES, "unsupported_runtime")
    inputs = record.get("inputs")
    check(
        isinstance(inputs, list) and all(isinstance(x, str) and len(x) <= 255 for x in inputs),
        "invalid_release_manifest",
    )
    db_bindings = record.get("db_bindings", [])
    check(
        isinstance(db_bindings, list)
        and all(isinstance(x, str) and len(x) <= 255 for x in db_bindings),
        "invalid_release_manifest",
    )
    check(isinstance(record.get("output"), str) and len(record["output"]) <= 255, "invalid_release_manifest")

    expected_conn_sha = record.get("connections_sha256")
    if expected_conn_sha is not None:
        check(matches(DIGEST, expected_conn_sha), "invalid_connections_digest")
        check(connections_bytes is not None, "missing_connections")
        check(1 <= len(connections_bytes) <= MAX_CONNECTIONS_BYTES, "invalid_connections_size")
        check(sha256_hex(connections_bytes) == expected_conn_sha, "connections_digest_mismatch")
        conn_obj = parse_strict_json(connections_bytes)
        check(isinstance(conn_obj, dict), "invalid_connections")
        has_connections = True
    else:
        check(connections_bytes is None, "unexpected_connections")
        has_connections = False
    return runtime, has_connections


def validate_approval_record(digest, approval_bytes, scope):
    digest_id(digest)
    check(1 <= len(approval_bytes) <= MAX_META_BYTES, "invalid_approval_size")
    obj = parse_strict_json(approval_bytes)
    check(
        isinstance(obj, dict)
        and set(obj.keys()) == {"record", "signature"}
        and matches(SIGNATURE, obj["signature"])
        and isinstance(obj["record"], dict),
        "invalid_approval",
    )
    rec = obj["record"]
    check(set(rec.keys()) == {"digest", "scope", "issued", "expires"}, "invalid_approval")
    check(rec["digest"] == digest, "approval_digest_mismatch")
    rec_scope = rec["scope"]
    check(
        isinstance(rec_scope, dict)
        and set(rec_scope.keys()) == {"tenant", "environment", "pool", "binding"},
        "invalid_approval_scope",
    )
    tenant, environment, pool = scope
    check(
        rec_scope["tenant"] == tenant
        and rec_scope["environment"] == environment
        and rec_scope["pool"] == pool,
        "approval_scope_mismatch",
        403,
    )
    binding = identifier(rec_scope["binding"], "invalid_binding")
    issued, expires = rec["issued"], rec["expires"]
    check(
        type(issued) is int
        and type(expires) is int
        and 0 < issued <= MAX_TIME
        and issued < expires <= MAX_TIME
        and expires - issued <= MAX_TTL_SECONDS,
        "invalid_approval_window",
    )
    return binding, issued, expires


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


def event(db, now, action, principal=None, role=None, digest=None, binding=None):
    db.execute(
        "INSERT INTO events(at, action, principal, role, digest, binding) VALUES (?,?,?,?,?,?)",
        (int(now), action, principal, role, digest, binding),
    )
    level = "warn" if action in ("principal_revoked", "approval_revoked") else "info"
    emit_audit_event(
        "registry",
        action,
        at=now,
        level=level,
        actor=principal,
        role=role,
        digest=digest,
        binding=binding,
    )


def approval_filename(tenant, environment, pool, binding):
    return f"{tenant}__{environment}__{pool}__{binding}.json"


class Registry:
    def __init__(self, root, *, clock=time.time):
        self.root = Path(root).resolve()
        self.db_path = self.root / "registry.db"
        self.blobs = self.root / "blobs"
        self.clock = clock

    def init(self):
        ensure_no_symlink(self.root)
        mkdir_private(self.root)
        mkdir_private(self.blobs)
        if not self.db_path.exists():
            with closing(sqlite3.connect(self.db_path, timeout=15, isolation_level=None)) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA foreign_keys=ON")
                db.executescript(SCHEMA)
            if os.name == "posix":
                try:
                    self.db_path.chmod(0o600)
                except OSError:
                    pass
        return self

    def _connect(self, *, create=False):
        if create:
            self.init()
        else:
            check(self.db_path.is_file(), "missing_registry", 503)
        db = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version != 1:
            db.close()
            raise Error(500, "unsupported_registry")
        return db

    @contextmanager
    def transaction(self, *, create=False):
        db = self._connect(create=create)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db, self.clock()
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def _blob_dir(self, digest):
        digest_id(digest)
        path = self.blobs / digest
        ensure_no_symlink(self.blobs)
        ensure_no_symlink(path)
        return path

    @contextmanager
    def authorized(self, who):
        # A request body can arrive after the operator revoked or rotated a
        # certificate. Re-check its fingerprint in the data transaction.
        with self.transaction() as (db, now):
            current = db.execute("SELECT * FROM principals WHERE principal=? AND enabled=1",
                                 (who["principal"],)).fetchone()
            check(current is not None and all(current[key] == who.get(key) for key in
                  ("role", "tenant", "environment", "pool", "binding", "auth", "fingerprint")),
                  "forbidden", 403)
            yield db, now

    def allow(self, principal, role, scope, auth, credential, *, binding=None):
        identifier(principal)
        check(role in ROLES, "invalid_role")
        tenant, environment, pool = (identifier(x) for x in scope)
        if role == "agent":
            binding = identifier(binding, "invalid_binding")
        else:
            check(binding is None, "unexpected_binding")
        check(auth in ("cert", "token"), "invalid_auth")
        fp = sha256_hex(credential)
        with self.transaction(create=True) as (db, now):
            existing = db.execute(
                "SELECT role, tenant, environment, pool, binding FROM principals WHERE principal=?",
                (principal,),
            ).fetchone()
            if existing:
                check(
                    (existing["role"], existing["tenant"], existing["environment"],
                     existing["pool"], existing["binding"])
                    == (role, tenant, environment, pool, binding),
                    "principal_scope_conflict",
                    409,
                )
            clash = db.execute(
                "SELECT principal FROM principals WHERE fingerprint=? AND principal<>?",
                (fp, principal),
            ).fetchone()
            check(clash is None, "credential_in_use", 409)
            db.execute(
                """INSERT INTO principals(principal,role,tenant,environment,pool,binding,auth,fingerprint,enabled,created_at)
                   VALUES (?,?,?,?,?,?,?,?,1,?)
                   ON CONFLICT(principal) DO UPDATE SET auth=excluded.auth, fingerprint=excluded.fingerprint, enabled=1""",
                (principal, role, tenant, environment, pool, binding, auth, fp, int(now)),
            )
            event(db, now, "principal_allowed", principal=principal, role=role, binding=binding)
        return {"principal": principal, "role": role, "tenant": tenant,
                "environment": environment, "pool": pool, "binding": binding, "fingerprint": fp}

    def revoke(self, principal):
        identifier(principal)
        with self.transaction() as (db, now):
            row = db.execute(
                "SELECT role, binding FROM principals WHERE principal=?", (principal,)
            ).fetchone()
            check(row is not None, "not_found", 404)
            db.execute("UPDATE principals SET enabled=0 WHERE principal=?", (principal,))
            event(db, now, "principal_revoked", principal=principal, role=row["role"], binding=row["binding"])
        return {"principal": principal, "enabled": False}

    def authenticate(self, auth, credential, claimed_name=None):
        fp = sha256_hex(credential)
        with self.transaction() as (db, _now):
            row = db.execute(
                "SELECT * FROM principals WHERE auth=? AND fingerprint=? AND enabled=1",
                (auth, fp),
            ).fetchone()
        check(row is not None, "forbidden", 403)
        if claimed_name is not None:
            check(claimed_name == row["principal"], "forbidden", 403)
        return dict(row)

    def publish_bundle(self, who, digest, project_bytes, release_bytes, connections_bytes=None):
        check(who["role"] == "ci", "forbidden", 403)
        # The loopback fixture supports legacy packages. A deployed registry
        # receives logical binding names only, never worker connection profiles.
        check(who["auth"] == "token" or connections_bytes is None, "private_bindings_required", 403)
        scope = (who["tenant"], who["environment"], who["pool"])
        runtime, has_connections = validate_release_bundle(
            digest, project_bytes, release_bytes, connections_bytes
        )
        bdir = self._blob_dir(digest)
        with self.authorized(who) as (db, now):
            existing = db.execute("SELECT * FROM releases WHERE digest=?", (digest,)).fetchone()
            if existing:
                check(
                    (existing["tenant"], existing["environment"], existing["pool"]) == scope
                    and existing["runtime"] == runtime
                    and bool(existing["has_connections"]) == has_connections,
                    "release_conflict",
                    409,
                )
            mkdir_private(bdir)
            changed = False
            changed |= write_immutable_file(bdir / "project.flow.json", project_bytes)
            changed |= write_immutable_file(bdir / "release.json", release_bytes)
            if connections_bytes is not None:
                changed |= write_immutable_file(bdir / "connections.json", connections_bytes)
            if not existing:
                db.execute(
                    """INSERT INTO releases(digest,tenant,environment,pool,runtime,has_connections,project_size,published_by,published_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (digest, scope[0], scope[1], scope[2], runtime,
                     int(has_connections), len(project_bytes), who["principal"], int(now)),
                )
                event(db, now, "release_published", principal=who["principal"], role="ci", digest=digest)
                return {"digest": digest, "runtime": runtime, "has_connections": has_connections,
                        "published": True, "idempotent": False}
            if changed:
                event(db, now, "release_reconciled", principal=who["principal"], role="ci", digest=digest)
            return {"digest": digest, "runtime": runtime, "has_connections": has_connections,
                    "published": True, "idempotent": True}

    def approve_digest(self, who, digest, approval_bytes):
        check(who["role"] == "approver", "forbidden", 403)
        scope = (who["tenant"], who["environment"], who["pool"])
        binding, issued, expires = validate_approval_record(digest, approval_bytes, scope)
        app_sha = sha256_hex(approval_bytes)
        bdir = self._blob_dir(digest)
        with self.authorized(who) as (db, now):
            rel = db.execute("SELECT * FROM releases WHERE digest=?", (digest,)).fetchone()
            check(rel is not None, "not_found", 404)
            check(
                (rel["tenant"], rel["environment"], rel["pool"]) == scope,
                "not_found",
                404,
            )
            prev = db.execute(
                """SELECT * FROM approvals
                   WHERE digest=? AND tenant=? AND environment=? AND pool=? AND binding=?""",
                (digest, scope[0], scope[1], scope[2], binding),
            ).fetchone()
            app_dir = bdir / "approvals"
            mkdir_private(app_dir)
            target = app_dir / approval_filename(scope[0], scope[1], scope[2], binding)
            if prev:
                if prev["sha256"] == app_sha:
                    ensure_no_symlink(target)
                    if not target.is_file() or sha256_hex(target.read_bytes()) != app_sha:
                        write_atomic_replace(target, approval_bytes)
                    return {"digest": digest, "binding": binding, "issued": issued,
                            "expires": expires, "approved": True, "idempotent": True}
                check(issued > prev["issued"], "stale_approval", 409)
            write_atomic_replace(target, approval_bytes)
            db.execute(
                """INSERT INTO approvals(digest,tenant,environment,pool,binding,issued,expires,sha256,approved_by,approved_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(digest,tenant,environment,pool,binding) DO UPDATE SET
                     issued=excluded.issued, expires=excluded.expires, sha256=excluded.sha256,
                     approved_by=excluded.approved_by, approved_at=excluded.approved_at""",
                (digest, scope[0], scope[1], scope[2], binding, issued, expires,
                 app_sha, who["principal"], int(now)),
            )
            event(db, now, "digest_approved", principal=who["principal"], role="approver",
                  digest=digest, binding=binding)
            return {"digest": digest, "binding": binding, "issued": issued,
                    "expires": expires, "approved": True, "idempotent": False}

    def _revoke_approval_tx(self, db, now, digest, scope, binding, actor, role):
        tenant, environment, pool = scope
        existing = db.execute(
            """SELECT 1 FROM approvals
               WHERE digest=? AND tenant=? AND environment=? AND pool=? AND binding=?""",
            (digest, tenant, environment, pool, binding),
        ).fetchone()
        check(existing is not None, "not_found", 404)
        db.execute(
            """DELETE FROM approvals
               WHERE digest=? AND tenant=? AND environment=? AND pool=? AND binding=?""",
            (digest, tenant, environment, pool, binding),
        )
        app_dir = self._blob_dir(digest) / "approvals"
        ensure_no_symlink(app_dir)
        target = app_dir / approval_filename(tenant, environment, pool, binding)
        ensure_no_symlink(target)
        if target.exists():
            check(target.is_file(), "storage_error", 500)
            target.unlink()
            sync_dir(app_dir)
        event(db, now, "approval_revoked", principal=actor, role=role,
              digest=digest, binding=binding)
        return {
            "digest": digest,
            "tenant": tenant,
            "environment": environment,
            "pool": pool,
            "binding": binding,
            "revoked": True,
        }

    def revoke_approval(self, digest, scope, binding, actor="cli", role=None):
        digest_id(digest)
        tenant, environment, pool = (identifier(x) for x in scope)
        binding = identifier(binding, "invalid_binding")
        with self.transaction() as (db, now):
            return self._revoke_approval_tx(
                db, now, digest, (tenant, environment, pool), binding, actor, role
            )

    def revoke_approval_as(self, who, digest, binding):
        check(who["role"] == "approver", "forbidden", 403)
        digest_id(digest)
        binding = identifier(binding, "invalid_binding")
        scope = (who["tenant"], who["environment"], who["pool"])
        with self.authorized(who) as (db, now):
            return self._revoke_approval_tx(
                db, now, digest, scope, binding, who["principal"], "approver"
            )

    def verify_integrity(self):
        errors = []
        with self.transaction() as (db, _now):
            releases = db.execute("SELECT * FROM releases ORDER BY digest").fetchall()
            approvals = db.execute(
                "SELECT * FROM approvals ORDER BY digest, tenant, environment, pool, binding"
            ).fetchall()

        expected_dirs = set()
        expected_files = {}
        expected_approvals = {}

        def check_regular_file(path, label):
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                errors.append(f"missing_file:{label}")
                return None
            except OSError:
                errors.append(f"stat_error:{label}")
                return None
            if stat.S_ISLNK(st.st_mode):
                errors.append(f"symlink:{label}")
                return None
            if not stat.S_ISREG(st.st_mode):
                errors.append(f"not_regular:{label}")
                return None
            if st.st_nlink > 1:
                errors.append(f"hardlink:{label}")
                return None
            try:
                return path.read_bytes()
            except OSError:
                errors.append(f"read_error:{label}")
                return None

        def check_dir(path, label):
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                errors.append(f"missing_dir:{label}")
                return False
            except OSError:
                errors.append(f"stat_error:{label}")
                return False
            if stat.S_ISLNK(st.st_mode):
                errors.append(f"symlink:{label}")
                return False
            if not stat.S_ISDIR(st.st_mode):
                errors.append(f"not_dir:{label}")
                return False
            return True

        blobs_ok = check_dir(self.blobs, "blobs")

        for rel in releases:
            digest = rel["digest"]
            expected_dirs.add(digest)
            expected = {"project.flow.json", "release.json"}
            if rel["has_connections"]:
                expected.add("connections.json")
            expected_files[digest] = expected
            bdir = self.blobs / digest
            if not blobs_ok or not check_dir(bdir, f"blobs/{digest}"):
                continue
            proj = check_regular_file(bdir / "project.flow.json", f"{digest}/project.flow.json")
            if proj is not None:
                if len(proj) != rel["project_size"] or sha256_hex(proj) != digest:
                    errors.append(f"hash_mismatch:{digest}/project.flow.json")
            rel_raw = check_regular_file(bdir / "release.json", f"{digest}/release.json")
            expected_conn_sha = None
            if rel_raw is not None:
                try:
                    rel_obj = parse_strict_json(rel_raw)
                    rec = rel_obj["record"] if isinstance(rel_obj, dict) else None
                    if (
                        not isinstance(rec, dict)
                        or rec.get("digest") != digest
                        or rec.get("runtime") != rel["runtime"]
                    ):
                        errors.append(f"manifest_mismatch:{digest}/release.json")
                    else:
                        expected_conn_sha = rec.get("connections_sha256")
                        if bool(expected_conn_sha is not None) != bool(rel["has_connections"]):
                            errors.append(f"manifest_mismatch:{digest}/release.json")
                except Error:
                    errors.append(f"invalid_manifest:{digest}/release.json")
            if rel["has_connections"]:
                conn = check_regular_file(bdir / "connections.json", f"{digest}/connections.json")
                if conn is not None and expected_conn_sha is not None:
                    if sha256_hex(conn) != expected_conn_sha:
                        errors.append(f"hash_mismatch:{digest}/connections.json")

        for app in approvals:
            digest = app["digest"]
            fname = approval_filename(app["tenant"], app["environment"], app["pool"], app["binding"])
            expected_approvals.setdefault(digest, set()).add(fname)
            if not blobs_ok:
                continue
            app_dir = self.blobs / digest / "approvals"
            if not check_dir(app_dir, f"{digest}/approvals"):
                continue
            data = check_regular_file(app_dir / fname, f"{digest}/approvals/{fname}")
            if data is not None and sha256_hex(data) != app["sha256"]:
                errors.append(f"hash_mismatch:{digest}/approvals/{fname}")

        if blobs_ok:
            for entry in sorted(self.blobs.iterdir(), key=lambda p: p.name):
                try:
                    st = os.lstat(entry)
                except OSError:
                    errors.append(f"stat_error:blobs/{entry.name}")
                    continue
                if stat.S_ISLNK(st.st_mode):
                    errors.append(f"symlink:blobs/{entry.name}")
                    continue
                if entry.name not in expected_dirs:
                    errors.append(f"orphan_blob:{entry.name}")
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    errors.append(f"not_dir:blobs/{entry.name}")
                    continue
                digest = entry.name
                allowed = expected_files[digest]
                for child in sorted(entry.iterdir(), key=lambda p: p.name):
                    try:
                        cst = os.lstat(child)
                    except OSError:
                        errors.append(f"stat_error:{digest}/{child.name}")
                        continue
                    if stat.S_ISLNK(cst.st_mode):
                        errors.append(f"symlink:{digest}/{child.name}")
                        continue
                    if child.name == "approvals":
                        if not stat.S_ISDIR(cst.st_mode):
                            errors.append(f"not_dir:{digest}/approvals")
                            continue
                        allowed_apps = expected_approvals.get(digest, set())
                        for app_entry in sorted(child.iterdir(), key=lambda p: p.name):
                            try:
                                ast = os.lstat(app_entry)
                            except OSError:
                                errors.append(f"stat_error:{digest}/approvals/{app_entry.name}")
                                continue
                            if stat.S_ISLNK(ast.st_mode):
                                errors.append(f"symlink:{digest}/approvals/{app_entry.name}")
                            elif app_entry.name not in allowed_apps:
                                errors.append(f"orphan_approval:{digest}/{app_entry.name}")
                    elif child.name not in allowed:
                        errors.append(f"orphan_file:{digest}/{child.name}")

        return {
            "ok": len(errors) == 0,
            "releases": len(releases),
            "approvals": len(approvals),
            "errors": errors,
        }

    def list_releases(self, who, limit=200):
        check(who["role"] in ("ci", "approver"), "forbidden", 403)
        limit = max(1, min(int(limit), 200))
        scope = (who["tenant"], who["environment"], who["pool"])
        with self.authorized(who) as (db, now):
            rows = db.execute(
                """SELECT digest, runtime, has_connections, project_size, published_at
                   FROM releases WHERE tenant=? AND environment=? AND pool=?
                   ORDER BY published_at DESC, digest ASC LIMIT ?""",
                (*scope, limit),
            ).fetchall()
            out = []
            for row in rows:
                apps = db.execute(
                    """SELECT binding, issued, expires FROM approvals
                       WHERE digest=? AND tenant=? AND environment=? AND pool=?
                       ORDER BY binding ASC""",
                    (row["digest"], *scope),
                ).fetchall()
                out.append({
                    "digest": row["digest"],
                    "runtime": row["runtime"],
                    "has_connections": bool(row["has_connections"]),
                    "project_size": row["project_size"],
                    "published_at": row["published_at"],
                    "approvals": [
                        {"binding": a["binding"], "issued": a["issued"], "expires": a["expires"],
                         "active": a["issued"] <= now < a["expires"]}
                        for a in apps
                    ],
                })
        return {"releases": out}

    def get_metadata(self, who, digest):
        digest_id(digest)
        scope = (who["tenant"], who["environment"], who["pool"])
        with self.authorized(who) as (db, now):
            rel = db.execute("SELECT * FROM releases WHERE digest=?", (digest,)).fetchone()
            check(rel is not None and (rel["tenant"], rel["environment"], rel["pool"]) == scope,
                  "not_found", 404)
            if who["role"] == "agent":
                app = db.execute(
                    """SELECT issued, expires FROM approvals
                       WHERE digest=? AND tenant=? AND environment=? AND pool=? AND binding=?""",
                    (digest, *scope, who["binding"]),
                ).fetchone()
                check(app is not None and app["issued"] <= now < app["expires"], "not_found", 404)
                return {
                    "digest": digest,
                    "runtime": rel["runtime"],
                    "has_connections": bool(rel["has_connections"]),
                    "binding": who["binding"],
                    "issued": app["issued"],
                    "expires": app["expires"],
                }
            apps = db.execute(
                """SELECT binding, issued, expires FROM approvals
                   WHERE digest=? AND tenant=? AND environment=? AND pool=?
                   ORDER BY binding ASC""",
                (digest, *scope),
            ).fetchall()
            return {
                "digest": digest,
                "runtime": rel["runtime"],
                "has_connections": bool(rel["has_connections"]),
                "project_size": rel["project_size"],
                "published_at": rel["published_at"],
                "approvals": [
                    {"binding": a["binding"], "issued": a["issued"], "expires": a["expires"],
                     "active": a["issued"] <= now < a["expires"]}
                    for a in apps
                ],
            }

    def fetch_file(self, who, digest, filename):
        digest_id(digest)
        check(filename in ALL_FILES, "not_found", 404)
        check(who["role"] in ("approver", "agent"), "forbidden", 403)
        scope = (who["tenant"], who["environment"], who["pool"])
        bdir = self._blob_dir(digest)
        with self.authorized(who) as (db, now):
            rel = db.execute("SELECT * FROM releases WHERE digest=?", (digest,)).fetchone()
            check(rel is not None and (rel["tenant"], rel["environment"], rel["pool"]) == scope,
                  "not_found", 404)
            check(who["auth"] == "token" or not rel["has_connections"], "private_bindings_required", 403)
            if who["role"] == "approver":
                check(filename in RELEASE_FILES, "forbidden", 403)
            else:
                app = db.execute(
                    """SELECT issued, expires, sha256 FROM approvals
                       WHERE digest=? AND tenant=? AND environment=? AND pool=? AND binding=?""",
                    (digest, *scope, who["binding"]),
                ).fetchone()
                check(app is not None and app["issued"] <= now < app["expires"], "not_found", 404)
            if filename == "connections.json":
                check(bool(rel["has_connections"]), "not_found", 404)
            if filename == "approval.json":
                ensure_no_symlink(bdir / "approvals")
                path = bdir / "approvals" / approval_filename(*scope, who["binding"])
            else:
                path = bdir / filename
            ensure_no_symlink(path)
            check(path.is_file(), "not_found", 404)
            data = path.read_bytes()
            if filename == "approval.json":
                check(sha256_hex(data) == app["sha256"], "storage_error", 500)
            elif filename == "project.flow.json":
                check(sha256_hex(data) == digest, "storage_error", 500)
            event(db, now, "file_fetched", principal=who["principal"], role=who["role"],
                  digest=digest, binding=who["binding"])
            return data

    def principals(self):
        with self.transaction() as (db, _now):
            rows = db.execute(
                """SELECT principal, role, tenant, environment, pool, binding, auth, enabled, created_at
                   FROM principals ORDER BY role, principal"""
            ).fetchall()
            return [dict(r) for r in rows]

    def all_releases(self, limit=200):
        limit = max(1, min(int(limit), 500))
        with self.transaction() as (db, now):
            rows = db.execute(
                """SELECT digest, tenant, environment, pool, runtime, has_connections, project_size, published_by, published_at
                   FROM releases ORDER BY published_at DESC, digest ASC LIMIT ?""",
                (limit,),
            ).fetchall()
            out = []
            for row in rows:
                apps = db.execute(
                    """SELECT binding, issued, expires, approved_by FROM approvals
                       WHERE digest=? AND tenant=? AND environment=? AND pool=?
                       ORDER BY binding ASC""",
                    (row["digest"], row["tenant"], row["environment"], row["pool"]),
                ).fetchall()
                item = dict(row)
                item["has_connections"] = bool(item["has_connections"])
                item["approvals"] = [
                    {**dict(a), "active": a["issued"] <= now < a["expires"]} for a in apps
                ]
                out.append(item)
            return out

    def events(self, limit=100):
        limit = max(1, min(int(limit), 500))
        with self.transaction() as (db, _now):
            rows = db.execute(
                "SELECT seq, at, action, principal, role, digest, binding FROM events ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]


class Handler(BaseHTTPRequestHandler):
    """Strict, single-request HTTP handler. Never logs URLs, headers or bodies."""

    def log_message(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply_json(code, {"error": "invalid_request"})

    def single(self, name, default=None):
        values = self.headers.get_all(name, [])
        check(len(values) <= 1)
        return values[0] if values else default

    def reply_json(self, status, obj):
        self.close_connection = True
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response_only(status)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def reply_raw(self, data, digest_header):
        self.close_connection = True
        self.send_response_only(200)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-PipeCraft-Digest", digest_header)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _read_body(self, limit):
        check(self.single("Transfer-Encoding") is None and self.single("Content-Encoding") is None)
        length = self.single("Content-Length", "0")
        check(re.fullmatch(r"[0-9]{1,10}", length))
        size = int(length)
        check(size <= limit, "too_large", 413)
        raw = self.rfile.read(size)
        check(len(raw) == size)
        return raw

    def _auth(self):
        authorization = self.single("Authorization", "")
        if self.server.tls is None:
            check(authorization.startswith("Bearer ") and matches(TOKEN, authorization[7:]),
                  "forbidden", 403)
            auth, credential = "token", authorization[7:].encode("ascii")
        else:
            check(not authorization, "forbidden", 403)
            auth, credential = "cert", self.connection.getpeercert(binary_form=True)
            check(credential, "forbidden", 403)
        claimed = self.single("X-PipeCraft-Principal")
        if claimed is None:
            claimed = self.single("X-PipeCraft-Agent")
        else:
            check(self.single("X-PipeCraft-Agent") is None)
        if claimed is not None:
            claimed = identifier(claimed, "forbidden")
        return self.server.registry.authenticate(auth, credential, claimed)

    def _dispatch(self):
        check(self.request_version in ("HTTP/1.0", "HTTP/1.1"))
        check(self.requestline.split()[1] == self.path)
        if self.command == "GET" and self.path == "/health":
            self._read_body(0)
            return ("json", 200, {"status": "ok"})

        who = self._auth()
        reg = self.server.registry

        if self.command == "GET" and self.path == "/releases":
            self._read_body(0)
            return ("json", 200, reg.list_releases(who))

        del_match = re.fullmatch(r"/releases/([a-f0-9]{64})/approvals/([a-z0-9][a-z0-9_-]{0,63})", self.path)
        if del_match is not None:
            check(self.command == "DELETE", "wrong_method", 405)
            self._read_body(0)
            digest, binding = del_match.groups()
            identifier(binding, "invalid_binding")
            return ("json", 200, reg.revoke_approval_as(who, digest, binding))

        match = re.fullmatch(r"/releases/([a-f0-9]{64})(?:/([a-z0-9._-]+))?", self.path)
        check(match is not None, "not_found", 404)
        digest, filename = match.groups()

        if self.command == "GET":
            self._read_body(0)
            if filename is None:
                return ("json", 200, reg.get_metadata(who, digest))
            data = reg.fetch_file(who, digest, filename)
            return ("raw", data, sha256_hex(data))

        if self.command == "POST" and filename is None:
            ctype = self.single("Content-Type", "").split(";")[0].strip().lower()
            check(ctype == "application/json", "expected_json", 415)
            raw = self._read_body(MAX_PUBLISH_BODY)
            body = parse_strict_json(raw)
            check(isinstance(body, dict) and set(body) <= {"project", "release", "connections"},
                  "invalid_request")
            proj_text = body.get("project")
            rel_text = body.get("release")
            conn_text = body.get("connections")
            check(isinstance(proj_text, str) and isinstance(rel_text, str), "invalid_request")
            check(conn_text is None or isinstance(conn_text, str), "invalid_request")
            result = reg.publish_bundle(
                who,
                digest,
                proj_text.encode("utf-8"),
                rel_text.encode("utf-8"),
                None if conn_text is None else conn_text.encode("utf-8"),
            )
            return ("json", 200, result)

        if self.command == "PUT" and filename == "approval.json":
            ctype = self.single("Content-Type", "").split(";")[0].strip().lower()
            check(ctype == "application/json", "expected_json", 415)
            raw = self._read_body(MAX_META_BYTES)
            result = reg.approve_digest(who, digest, raw)
            return ("json", 200, result)

        raise Error(405, "wrong_method")

    def _handle(self):
        try:
            kind, *rest = self._dispatch()
        except Error as exc:
            self.reply_json(exc.status, {"error": exc.code})
        except (ValueError, RecursionError):
            self.send_error(400)
        except (OSError, sqlite3.Error):
            self.reply_json(503, {"error": "unavailable"})
        else:
            if kind == "raw":
                self.reply_raw(rest[0], rest[1])
            else:
                self.reply_json(rest[0], rest[1])

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle


class Server(ThreadingHTTPServer):
    allow_reuse_address = os.name == "posix"

    def __init__(self, address, registry, tls=None):
        check(tls is not None or address[0] == "127.0.0.1", "loopback_required")
        self.registry = registry
        self.tls = tls
        self.slots = threading.BoundedSemaphore(32)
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
        if self.tls is not None:
            try:
                request = self.tls.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                return
        try:
            super().finish_request(request, client_address)
        finally:
            if self.tls is not None:
                try:
                    request.close()
                except OSError:
                    pass


def tls_context(cert, key, ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    ctx.load_verify_locations(cafile=ca)
    return ctx


def _add_scope(parser):
    parser.add_argument("--tenant", default="demo")
    parser.add_argument("--environment", default="qa")
    parser.add_argument("--pool", default="default")


def _add_auth(parser):
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--client-cert", help="PEM leaf certificate to pin by SHA-256")
    group.add_argument("--token-file", help="Dev-loopback bearer token file")


def main(argv=None):
    parser = argparse.ArgumentParser(description="PipeCraft Private Registry")
    parser.add_argument("--root", required=True, help="Private registry state directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Initialize registry storage")

    for cmd_name, role in (("allow-ci", "ci"), ("allow-approver", "approver"), ("allow-agent", "agent")):
        p = sub.add_parser(cmd_name, help=f"Enroll a {role} identity")
        p.add_argument("--name", required=True)
        _add_scope(p)
        if role == "agent":
            p.add_argument("--binding", default="v1")
        _add_auth(p)
        p.set_defaults(_role=role)

    p_rev = sub.add_parser("revoke", help="Revoke an enrolled identity")
    p_rev.add_argument("--name", required=True)

    p_rev_app = sub.add_parser("revoke-approval", help="Revoke a stored release approval")
    p_rev_app.add_argument("--digest", required=True)
    _add_scope(p_rev_app)
    p_rev_app.add_argument("--binding", default="v1")

    sub.add_parser("verify", help="Verify registry database and blob integrity")

    sub.add_parser("principals", help="List enrolled identities")

    p_rel = sub.add_parser("releases", help="List stored releases")
    p_rel.add_argument("--limit", type=int, default=200)

    p_ev = sub.add_parser("events", help="List audit events")
    p_ev.add_argument("--limit", type=int, default=100)

    p_serve = sub.add_parser("serve", help="Run the Private Registry HTTPS server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=9444)
    p_serve.add_argument("--dev-loopback", action="store_true")
    p_serve.add_argument("--ca")
    p_serve.add_argument("--cert")
    p_serve.add_argument("--key")

    args = parser.parse_args(argv)
    reg = Registry(args.root)
    try:
        production = os.environ.get("PIPECRAFT_PRODUCTION") == "1"
        if production:
            check(not getattr(args, "dev_loopback", False) and not getattr(args, "token_file", None),
                  "mtls_required")
            if args.command != "init":
                with reg.transaction() as (db, _):
                    check(not db.execute("SELECT 1 FROM principals WHERE auth='token' AND enabled=1 LIMIT 1").fetchone(),
                          "dev_identity_enabled")
                    check(not db.execute("SELECT 1 FROM releases WHERE has_connections=1 LIMIT 1").fetchone(),
                          "private_bindings_required")
        if args.command == "init":
            reg.init()
            print(json.dumps({"initialized": True}))
        elif args.command in ("allow-ci", "allow-approver", "allow-agent"):
            if args.client_cert:
                auth, cred = "cert", cert_der_from_pem(args.client_cert)
            else:
                auth, cred = "token", read_token(args.token_file)
            result = reg.allow(
                args.name,
                args._role,
                (args.tenant, args.environment, args.pool),
                auth,
                cred,
                binding=getattr(args, "binding", None),
            )
            print(json.dumps(result))
        elif args.command == "revoke":
            print(json.dumps(reg.revoke(args.name)))
        elif args.command == "revoke-approval":
            print(json.dumps(reg.revoke_approval(
                args.digest, (args.tenant, args.environment, args.pool), args.binding
            )))
        elif args.command == "verify":
            result = reg.verify_integrity()
            print(json.dumps(result))
            return 0 if result["ok"] else 1
        elif args.command == "principals":
            print(json.dumps(reg.principals()))
        elif args.command == "releases":
            print(json.dumps(reg.all_releases(args.limit)))
        elif args.command == "events":
            print(json.dumps(reg.events(args.limit)))
        elif args.command == "serve":
            if args.dev_loopback:
                check(args.host == "127.0.0.1", "loopback_required")
                check(not any((args.ca, args.cert, args.key)), "invalid_tls_config")
                tls = None
            else:
                check(all((args.ca, args.cert, args.key)), "tls_required")
                tls = tls_context(args.cert, args.key, args.ca)
            if not production:
                reg.init()
            server = Server((args.host, args.port), reg, tls=tls)
            server.daemon_threads = False
            if threading.current_thread() is threading.main_thread():
                def stop(_signum, _frame):
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    threading.Thread(target=server.shutdown, daemon=True).start()
                signal.signal(signal.SIGTERM, stop)
            print(json.dumps({"listening": f"{args.host}:{server.server_port}",
                              "tls": tls is not None}), flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
    except Error as exc:
        print(json.dumps({"error": exc.code}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
