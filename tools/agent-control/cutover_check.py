#!/usr/bin/env python3
"""Shadow-run and production cutover readiness verifier for PipeCraft.

Checks optional legacy SQLite control.db quiescence, production PostgreSQL
control ledger readiness, private registry integrity, and legacy vs production
CSV parity without leaking row values, headers, or secrets.

Exit codes:
  0  All requested checks passed (no blockers)
  2  Cutover blockers detected
  1  Operational error
"""

import argparse
from contextlib import closing
import csv
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

import control
import private_registry


DIGEST_RE = re.compile(r"^[a-f0-9]{64}$")
AUTHORITY_RE = re.compile(r"^[a-f0-9]{32}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
CHUNK_SIZE = 1024 * 1024

TARGET_BLOCKER_ERRORS = frozenset({
    "invalid_authority_config",
    "verified_postgres_tls_required",
    "postgres_primary_required",
    "postgres_durability_required",
    "restricted_role_required",
    "authority_mismatch",
    "dispatch_held",
    "missing_authority",
})


class CheckError(RuntimeError):
    """Fixed error code for operational failures."""


def _is_reparse_or_symlink(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return True
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def _ensure_safe_path(path, *, expect_dir=False, expect_file=False):
    if not path.exists() and not os.path.lexists(path):
        raise CheckError("path_not_found")
    if _is_reparse_or_symlink(path):
        raise CheckError("symlink_not_allowed")
    info = path.lstat()
    if expect_dir and not stat.S_ISDIR(info.st_mode):
        raise CheckError("expected_directory")
    if expect_file and not stat.S_ISREG(info.st_mode):
        raise CheckError("expected_regular_file")
    return info


def _sha256_file(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def check_legacy_db(db_path, blockers):
    path = Path(db_path)
    _ensure_safe_path(path, expect_file=True)
    uri = path.absolute().as_uri() + "?mode=ro"
    details = {"path": str(path), "enabled_schedules": 0, "running_runs": 0, "committing_runs": 0}
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute("PRAGMA query_only=ON")
            tables = {
                row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "schedules" not in tables or "runs" not in tables:
                raise CheckError("legacy_schema_missing")
            enabled_schedules = int(
                db.execute("SELECT COUNT(*) FROM schedules WHERE enabled=1").fetchone()[0]
            )
            running_runs = int(
                db.execute("SELECT COUNT(*) FROM runs WHERE state='running'").fetchone()[0]
            )
            committing_runs = int(
                db.execute("SELECT COUNT(*) FROM runs WHERE state='committing'").fetchone()[0]
            )
    except sqlite3.Error:
        raise CheckError("legacy_sqlite_read_failed") from None

    details["enabled_schedules"] = enabled_schedules
    details["running_runs"] = running_runs
    details["committing_runs"] = committing_runs
    if enabled_schedules > 0:
        blockers.append({
            "check": "legacy_db",
            "code": "legacy_enabled_schedules",
            "count": enabled_schedules,
        })
    if running_runs > 0:
        blockers.append({
            "check": "legacy_db",
            "code": "legacy_running_runs",
            "count": running_runs,
        })
    if committing_runs > 0:
        blockers.append({
            "check": "legacy_db",
            "code": "legacy_committing_runs",
            "count": committing_runs,
        })
    return details


def check_target_db(target_spec, min_approval_days, blockers):
    if not isinstance(target_spec, str) or not target_spec.startswith("@") or len(target_spec) < 2:
        raise CheckError("target_dsn_file_required")
    dsn_file = Path(target_spec[1:])
    _ensure_safe_path(dsn_file, expect_file=True)

    details = {
        "production": False,
        "ready": False,
        "held": None,
        "restore_pending": None,
        "enabled_admins": 0,
        "enabled_token_agents": 0,
        "active_releases": 0,
        "expiring_releases": 0,
        "missing_worker_scopes": [],
        "min_approval_days": int(min_approval_days),
    }

    mode = os.environ.get("PIPECRAFT_PRODUCTION", "0")
    authority_id = os.environ.get("PIPECRAFT_AUTHORITY_ID")
    if mode != "1":
        blockers.append({"check": "target_db", "code": "production_mode_required"})
        return details
    if not AUTHORITY_RE.fullmatch(authority_id or ""):
        blockers.append({"check": "target_db", "code": "invalid_authority_config"})
        return details

    ledger = control.Ledger(target_spec, clock=None)
    try:
        with ledger.transaction(operation="inspect") as (db, now):
            auth = dict(db.authority)
            is_prod = auth.get("authority_id") is not None
            held = bool(auth.get("held"))
            restore_pending = bool(auth.get("restore_pending"))
            details["production"] = is_prod
            details["held"] = held
            details["restore_pending"] = restore_pending
            details["ready"] = is_prod and not held and not restore_pending
            if not is_prod:
                blockers.append({"check": "target_db", "code": "target_not_production"})
            if held:
                blockers.append({"check": "target_db", "code": "target_dispatch_held"})
            if restore_pending:
                blockers.append({"check": "target_db", "code": "target_restore_pending"})

            admin_rows = db.execute(
                """SELECT u.role_id, r.permissions_json
                   FROM users u JOIN roles r ON r.role_id=u.role_id
                   WHERE u.enabled=1"""
            ).fetchall()
            enabled_admins = 0
            for row in admin_rows:
                perms = control.parse_permissions(row["permissions_json"])
                if row["role_id"] == "admin" or "users:manage" in perms:
                    enabled_admins += 1
            details["enabled_admins"] = enabled_admins
            if enabled_admins < 1:
                blockers.append({"check": "target_db", "code": "target_no_enabled_admin"})

            token_agents = int(
                db.execute(
                    "SELECT COUNT(*) AS n FROM agents WHERE enabled=1 AND auth='token'"
                ).fetchone()["n"]
            )
            details["enabled_token_agents"] = token_agents
            if token_agents > 0:
                blockers.append({
                    "check": "target_db",
                    "code": "target_enabled_token_agents",
                    "count": token_agents,
                })

            releases = db.execute(
                """SELECT tenant, environment, pool, binding, release_id, runtime, issued, expires
                   FROM release_catalog
                   WHERE enabled=1 AND issued<=? AND expires>?
                   ORDER BY tenant, environment, pool, binding, release_id""",
                (now, now),
            ).fetchall()
            details["active_releases"] = len(releases)
            if not releases:
                blockers.append({"check": "target_db", "code": "target_no_active_releases"})

            min_expires = now + (int(min_approval_days) * 86400)
            expiring = sum(1 for r in releases if r["expires"] <= min_expires)
            details["expiring_releases"] = expiring
            if expiring > 0:
                blockers.append({
                    "check": "target_db",
                    "code": "target_release_expiring_soon",
                    "count": expiring,
                })

            pool_windows = {
                (r["tenant"], r["environment"], r["pool"]): int(r["online_window_seconds"])
                for r in db.execute(
                    "SELECT tenant, environment, pool, online_window_seconds FROM pools"
                ).fetchall()
            }
            agents = db.execute(
                """SELECT tenant, environment, pool, binding, runtime, runtimes_json, last_seen
                   FROM agents
                   WHERE enabled=1 AND draining=0 AND runtime IS NOT NULL AND last_seen IS NOT NULL"""
            ).fetchall()

            missing_scopes = []
            seen_scopes = set()
            for rel in releases:
                scope_tuple = (rel["tenant"], rel["environment"], rel["pool"])
                req_key = (*scope_tuple, rel["binding"], rel["runtime"])
                if req_key in seen_scopes:
                    continue
                seen_scopes.add(req_key)
                window = pool_windows.get(scope_tuple, 30)
                cutoff = now - window
                matched = False
                for ag in agents:
                    if (ag["tenant"], ag["environment"], ag["pool"], ag["binding"]) != (
                        rel["tenant"], rel["environment"], rel["pool"], rel["binding"]
                    ):
                        continue
                    if float(ag["last_seen"]) < cutoff:
                        continue
                    runtimes = control.parse_runtimes(ag["runtimes_json"])
                    if rel["runtime"] in runtimes:
                        matched = True
                        break
                if not matched:
                    scope_label = f"{rel['tenant']}/{rel['environment']}/{rel['pool']}/{rel['binding']}/{rel['runtime']}"
                    missing_scopes.append(scope_label)

            details["missing_worker_scopes"] = missing_scopes
            if missing_scopes:
                blockers.append({
                    "check": "target_db",
                    "code": "target_missing_online_worker",
                    "count": len(missing_scopes),
                    "scopes": missing_scopes,
                })
    except control.Error as exc:
        code = str(exc)
        if code in TARGET_BLOCKER_ERRORS:
            blockers.append({"check": "target_db", "code": code})
            return details
        raise CheckError(code) from None

    if details["ready"]:
        # Double-check control.py's own readiness gate when not held.
        try:
            ready_res = ledger.admin(control.parser().parse_args(["--db", target_spec, "ready"]))
            if not ready_res.get("ready") or not ready_res.get("production"):
                details["ready"] = False
                blockers.append({"check": "target_db", "code": "target_not_ready"})
        except control.Error as exc:
            code = str(exc)
            if code in TARGET_BLOCKER_ERRORS:
                details["ready"] = False
                blockers.append({"check": "target_db", "code": code})
            else:
                raise CheckError(code) from None

    return details


def _check_registry_blobs_fallback(root, db, blockers):
    blobs = root / "blobs"
    releases = db.execute(
        "SELECT digest, tenant, environment, pool, has_connections FROM releases ORDER BY digest"
    ).fetchall()
    checked_releases = 0
    checked_approvals = 0
    if releases:
        if not blobs.exists() and not os.path.lexists(blobs):
            blockers.append({"check": "registry", "code": "registry_blobs_missing"})
            return checked_releases, checked_approvals
        if _is_reparse_or_symlink(blobs) or not stat.S_ISDIR(blobs.lstat().st_mode):
            blockers.append({"check": "registry", "code": "registry_symlink_detected"})
            return checked_releases, checked_approvals

    for rel in releases:
        digest = rel["digest"]
        if not DIGEST_RE.fullmatch(digest or ""):
            blockers.append({"check": "registry", "code": "registry_invalid_digest"})
            continue
        bdir = blobs / digest
        if not os.path.lexists(bdir):
            blockers.append({"check": "registry", "code": "registry_blob_missing", "digest": digest})
            continue
        if _is_reparse_or_symlink(bdir) or not stat.S_ISDIR(bdir.lstat().st_mode):
            blockers.append({"check": "registry", "code": "registry_symlink_detected", "digest": digest})
            continue

        proj_path = bdir / "project.flow.json"
        if not os.path.lexists(proj_path):
            blockers.append({"check": "registry", "code": "registry_blob_missing", "digest": digest})
        elif _is_reparse_or_symlink(proj_path) or not stat.S_ISREG(proj_path.lstat().st_mode):
            blockers.append({"check": "registry", "code": "registry_symlink_detected", "digest": digest})
        else:
            actual, _ = _sha256_file(proj_path)
            if not hmac.compare_digest(actual, digest):
                blockers.append({"check": "registry", "code": "registry_blob_hash_mismatch", "digest": digest})

        rel_path = bdir / "release.json"
        if not os.path.lexists(rel_path):
            blockers.append({"check": "registry", "code": "registry_blob_missing", "digest": digest})
        elif _is_reparse_or_symlink(rel_path) or not stat.S_ISREG(rel_path.lstat().st_mode):
            blockers.append({"check": "registry", "code": "registry_symlink_detected", "digest": digest})
        else:
            try:
                rel_obj = json.loads(rel_path.read_bytes().decode("utf-8"))
                if not isinstance(rel_obj, dict) or not isinstance(rel_obj.get("record"), dict):
                    blockers.append({"check": "registry", "code": "registry_manifest_invalid", "digest": digest})
                elif rel_obj["record"].get("digest") != digest:
                    blockers.append({"check": "registry", "code": "registry_manifest_digest_mismatch", "digest": digest})
            except (UnicodeDecodeError, ValueError, RecursionError):
                blockers.append({"check": "registry", "code": "registry_manifest_invalid", "digest": digest})

        conn_path = bdir / "connections.json"
        if int(rel["has_connections"]) == 0 and os.path.lexists(conn_path):
            blockers.append({"check": "registry", "code": "registry_unexpected_connections", "digest": digest})

        checked_releases += 1

        apps = db.execute(
            """SELECT tenant, environment, pool, binding, sha256
               FROM approvals WHERE digest=? ORDER BY tenant, environment, pool, binding""",
            (digest,),
        ).fetchall()
        app_dir = bdir / "approvals"
        for app in apps:
            if not all(
                ID_RE.fullmatch(app[k] or "") for k in ("tenant", "environment", "pool", "binding")
            ) or not DIGEST_RE.fullmatch(app["sha256"] or ""):
                blockers.append({"check": "registry", "code": "registry_invalid_approval_row", "digest": digest})
                continue
            if not os.path.lexists(app_dir) or _is_reparse_or_symlink(app_dir) or not stat.S_ISDIR(app_dir.lstat().st_mode):
                blockers.append({"check": "registry", "code": "registry_blob_missing", "digest": digest})
                continue
            fname = private_registry.approval_filename(
                app["tenant"], app["environment"], app["pool"], app["binding"]
            )
            apath = app_dir / fname
            if not os.path.lexists(apath):
                blockers.append({"check": "registry", "code": "registry_blob_missing", "digest": digest})
            elif _is_reparse_or_symlink(apath) or not stat.S_ISREG(apath.lstat().st_mode):
                blockers.append({"check": "registry", "code": "registry_symlink_detected", "digest": digest})
            else:
                actual, _ = _sha256_file(apath)
                if not hmac.compare_digest(actual, app["sha256"]):
                    blockers.append({"check": "registry", "code": "registry_blob_hash_mismatch", "digest": digest})
            checked_approvals += 1

    return checked_releases, checked_approvals


def check_registry_root(registry_root, blockers):
    root = Path(registry_root)
    _ensure_safe_path(root, expect_dir=True)
    db_path = root / "registry.db"
    _ensure_safe_path(db_path, expect_file=True)

    details = {
        "root": str(root),
        "enabled_token_principals": 0,
        "bundled_connection_releases": 0,
        "integrity_ok": True,
        "used_native_verify_integrity": False,
        "releases_checked": 0,
        "approvals_checked": 0,
    }

    reg = private_registry.Registry(root)
    if hasattr(reg, "verify_integrity"):
        details["used_native_verify_integrity"] = True
        try:
            res = reg.verify_integrity()
        except (private_registry.Error, OSError, sqlite3.Error, ValueError):
            details["integrity_ok"] = False
            blockers.append({"check": "registry", "code": "registry_integrity_failed"})
        else:
            if res is False or (isinstance(res, dict) and res.get("ok") is False):
                details["integrity_ok"] = False
                blockers.append({"check": "registry", "code": "registry_integrity_failed"})

    uri = db_path.absolute().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                details["integrity_ok"] = False
                blockers.append({"check": "registry", "code": "registry_unsupported_version"})
                return details

            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                details["integrity_ok"] = False
                blockers.append({"check": "registry", "code": "registry_sqlite_corrupt"})

            tables = {
                row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if not {"principals", "releases", "approvals"}.issubset(tables):
                raise CheckError("registry_schema_missing")

            token_principals = int(
                db.execute(
                    "SELECT COUNT(*) FROM principals WHERE enabled=1 AND auth='token'"
                ).fetchone()[0]
            )
            details["enabled_token_principals"] = token_principals
            if token_principals > 0:
                blockers.append({
                    "check": "registry",
                    "code": "registry_enabled_token_principals",
                    "count": token_principals,
                })

            bundled = int(
                db.execute(
                    "SELECT COUNT(*) FROM releases WHERE has_connections=1"
                ).fetchone()[0]
            )
            details["bundled_connection_releases"] = bundled
            if bundled > 0:
                blockers.append({
                    "check": "registry",
                    "code": "registry_bundled_connections",
                    "count": bundled,
                })

            before = len(blockers)
            checked_rel, checked_app = _check_registry_blobs_fallback(root.absolute(), db, blockers)
            details["releases_checked"] = checked_rel
            details["approvals_checked"] = checked_app
            if len(blockers) > before:
                details["integrity_ok"] = False
    except sqlite3.Error:
        raise CheckError("registry_sqlite_read_failed") from None

    return details


def _csv_metrics(path):
    csv.field_size_limit(16 * 1024 * 1024)
    header_hash = None
    header_count = 0
    row_count = 0
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream)
            for idx, row in enumerate(reader):
                if idx == 0:
                    header_count = len(row)
                    encoded = json.dumps(row, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    header_hash = hashlib.sha256(encoded).hexdigest()
                else:
                    row_count += 1
    except (UnicodeDecodeError, csv.Error):
        raise CheckError("csv_parse_failed") from None
    return header_hash, header_count, row_count


def compare_csv_pair(legacy_path, prod_path, blockers):
    legacy = Path(legacy_path)
    prod = Path(prod_path)
    _ensure_safe_path(legacy, expect_file=True)
    _ensure_safe_path(prod, expect_file=True)

    legacy_sha, legacy_bytes = _sha256_file(legacy)
    prod_sha, prod_bytes = _sha256_file(prod)
    legacy_hh, legacy_hc, legacy_rows = _csv_metrics(legacy)
    prod_hh, prod_hc, prod_rows = _csv_metrics(prod)

    byte_match = legacy_bytes == prod_bytes and hmac.compare_digest(legacy_sha, prod_sha)
    header_match = legacy_hc == prod_hc and (
        legacy_hh == prod_hh if legacy_hh is not None and prod_hh is not None else legacy_hh is prod_hh
    )
    row_count_match = legacy_rows == prod_rows

    if not header_match:
        blockers.append({
            "check": "compare_csv",
            "code": "csv_header_mismatch",
            "legacy_path": str(legacy),
            "prod_path": str(prod),
        })
    if not row_count_match:
        blockers.append({
            "check": "compare_csv",
            "code": "csv_row_count_mismatch",
            "legacy_path": str(legacy),
            "prod_path": str(prod),
            "legacy_row_count": legacy_rows,
            "prod_row_count": prod_rows,
        })
    if not byte_match:
        blockers.append({
            "check": "compare_csv",
            "code": "csv_content_mismatch",
            "legacy_path": str(legacy),
            "prod_path": str(prod),
        })

    return {
        "legacy_path": str(legacy),
        "prod_path": str(prod),
        "byte_match": byte_match,
        "legacy_sha256": legacy_sha,
        "prod_sha256": prod_sha,
        "legacy_bytes": legacy_bytes,
        "prod_bytes": prod_bytes,
        "header_match": header_match,
        "legacy_header_count": legacy_hc,
        "prod_header_count": prod_hc,
        "legacy_row_count": legacy_rows,
        "prod_row_count": prod_rows,
    }


def build_parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--legacy-db", type=Path, help="legacy SQLite control.db path")
    cli.add_argument("--target-db", help="@path to production PostgreSQL DSN file")
    cli.add_argument("--registry-root", type=Path, help="private registry root directory")
    cli.add_argument(
        "--compare-csv",
        nargs=2,
        action="append",
        default=[],
        metavar=("LEGACY", "PROD"),
        help="compare legacy and production CSV outputs byte-for-byte (repeatable)",
    )
    cli.add_argument("--min-approval-days", type=int, default=7,
                     help="minimum remaining approval validity in days (default: 7)")
    cli.add_argument("--json", action="store_true", help="emit JSON output")
    return cli


def format_text(result):
    lines = []
    if result["ready"]:
        lines.append("READY: 0 blockers")
    else:
        lines.append(f"BLOCKED: {len(result['blockers'])} blocker(s)")
        for b in result["blockers"]:
            extra = ""
            if "count" in b:
                extra += f" count={b['count']}"
            if "scopes" in b:
                extra += f" scopes={','.join(b['scopes'])}"
            lines.append(f"[{b['check']}] {b['code']}{extra}")
    return "\n".join(lines)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    if not (args.legacy_db or args.target_db or args.registry_root or args.compare_csv):
        print('{"error":"no_check_requested"}', file=sys.stderr)
        return 1
    if args.min_approval_days < 0:
        print('{"error":"invalid_min_approval_days"}', file=sys.stderr)
        return 1

    blockers = []
    checks = {}
    try:
        if args.legacy_db is not None:
            checks["legacy_db"] = check_legacy_db(args.legacy_db, blockers)
        if args.target_db is not None:
            checks["target_db"] = check_target_db(args.target_db, args.min_approval_days, blockers)
        if args.registry_root is not None:
            checks["registry"] = check_registry_root(args.registry_root, blockers)
        if args.compare_csv:
            checks["compare_csv"] = [
                compare_csv_pair(legacy, prod, blockers)
                for legacy, prod in args.compare_csv
            ]
    except CheckError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, separators=(",", ":")))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except OSError:
        if args.json:
            print('{"error":"io_error"}')
        else:
            print("ERROR: io_error", file=sys.stderr)
        return 1

    result = {
        "ready": not blockers,
        "blocker_count": len(blockers),
        "blockers": blockers,
        "checks": checks,
    }
    if args.json:
        print(json.dumps(result, separators=(",", ":")))
    else:
        print(format_text(result))
    return 0 if result["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
