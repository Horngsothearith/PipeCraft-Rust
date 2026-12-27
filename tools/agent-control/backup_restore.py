#!/usr/bin/env python3
"""PostgreSQL ledger backup, manifest verification, and fenced restore helper.

Subcommands:
  backup     Inspect ledger authority/inventory and run pg_dump without secrets in argv.
  verify     Validate strict manifest schema (no traversal/symlinks) and dump SHA-256.
  reconcile  Orchestrate fence-restore -> resume-dispatch --reconciled -> ready.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

import control


FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_DSN_BYTES = 16384
CHUNK_SIZE = 1024 * 1024

MANIFEST_KEYS = frozenset({
    "authority_id",
    "dump_file",
    "dump_sha256",
    "created_at",
    "volumes",
    "active_runs",
})
VOLUME_KEYS = frozenset({"agent", "volume"})
ACTIVE_RUN_KEYS = frozenset({"run_id", "owner", "volume", "attempt", "state"})

AUTHORITY_RE = re.compile(r"^[a-f0-9]{32}$")
DIGEST_RE = re.compile(r"^[a-f0-9]{64}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DEVICE_RE = re.compile(r"^(?:con|aux|prn|nul|com[0-9]|lpt[0-9])(?:\.|$)", re.IGNORECASE)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

STRIP_PG_ENV = (
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGDATABASE",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGCONNECT_TIMEOUT",
    "PGOPTIONS",
    "PGTARGETSESSIONATTRS",
)
CONNINFO_TO_PGENV = {
    "host": "PGHOST",
    "hostaddr": "PGHOSTADDR",
    "port": "PGPORT",
    "dbname": "PGDATABASE",
    "user": "PGUSER",
    "password": "PGPASSWORD",
    "passfile": "PGPASSFILE",
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "options": "PGOPTIONS",
    "target_session_attrs": "PGTARGETSESSIONATTRS",
}


class BackupError(RuntimeError):
    """Fixed error code safe to surface without leaking secrets."""


def _is_reparse_or_symlink(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return True
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def _ensure_safe_file(path, *, single_link=False):
    if not os.path.lexists(path):
        raise BackupError("file_not_found")
    if _is_reparse_or_symlink(path):
        raise BackupError("symlink_not_allowed")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise BackupError("expected_regular_file")
    if single_link and info.st_nlink != 1:
        raise BackupError("hardlink_not_allowed")
    return info


def _ensure_safe_dir(path, *, create=False):
    if os.path.lexists(path):
        if _is_reparse_or_symlink(path):
            raise BackupError("symlink_not_allowed")
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise BackupError("expected_directory")
        return path
    if not create:
        raise BackupError("directory_not_found")
    path.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(path):
        raise BackupError("symlink_not_allowed")
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _chmod_private(path):
    if os.name == "posix":
        os.chmod(path, 0o600)


def _write_private_atomic(path, data):
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _chmod_private(tmp)
        os.replace(tmp, path)
        _chmod_private(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _sha256_file(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise BackupError("duplicate_manifest_key")
        obj[key] = value
    return obj


def _reject_constant(_val):
    raise BackupError("invalid_manifest_value")


def _reject_float(_val):
    raise BackupError("invalid_manifest_value")


def _load_dsn_env(dsn_file):
    _ensure_safe_file(dsn_file)
    try:
        import psycopg
    except ImportError:
        raise BackupError("postgres_driver_required") from None
    try:
        with dsn_file.open("rb") as stream:
            raw = stream.read(MAX_DSN_BYTES + 1)
        if len(raw) > MAX_DSN_BYTES or b"\0" in raw:
            raise BackupError("invalid_postgres_config")
        dsn = raw.decode("utf-8-sig").strip()
        info = psycopg.conninfo.conninfo_to_dict(dsn)
    except BackupError:
        raise
    except (OSError, ValueError, psycopg.Error):
        raise BackupError("invalid_postgres_config") from None
    if not info.get("dbname"):
        raise BackupError("invalid_postgres_config")
    production = os.environ.get("PIPECRAFT_PRODUCTION", "0") == "1"
    if production:
        hosts = info.get("host", "").split(",")
        if (not info.get("user") or info.get("service") or info.get("sslmode") != "verify-full"
                or not info.get("sslrootcert")
                or any(not h or h.strip() != h or h.startswith(("/", "@")) for h in hosts)):
            raise BackupError("verified_postgres_tls_required")

    env = dict(os.environ)
    for key in STRIP_PG_ENV:
        env.pop(key, None)
    for conn_key, pg_key in CONNINFO_TO_PGENV.items():
        if conn_key in info and info[conn_key] is not None and info[conn_key] != "":
            env[pg_key] = str(info[conn_key])
    if production:
        env["PGSSLMODE"] = "verify-full"
        env["PGTARGETSESSIONATTRS"] = "read-write"
    return env


def _validate_dump_filename(name):
    if not isinstance(name, str):
        raise BackupError("invalid_dump_file")
    if "/" in name or "\\" in name or ".." in name or os.path.isabs(name):
        raise BackupError("invalid_dump_file")
    if not SAFE_FILENAME_RE.fullmatch(name) or DEVICE_RE.match(name):
        raise BackupError("invalid_dump_file")
    return name


def validate_manifest(obj):
    if type(obj) is not dict or set(obj.keys()) != MANIFEST_KEYS:
        raise BackupError("invalid_manifest_schema")

    authority_id = obj["authority_id"]
    if not isinstance(authority_id, str) or (
        authority_id != "unbound" and not AUTHORITY_RE.fullmatch(authority_id)
    ):
        raise BackupError("invalid_manifest_authority")

    _validate_dump_filename(obj["dump_file"])

    if not isinstance(obj["dump_sha256"], str) or not DIGEST_RE.fullmatch(obj["dump_sha256"]):
        raise BackupError("invalid_manifest_digest")

    created_at = obj["created_at"]
    if not isinstance(created_at, str) or not ISO_UTC_RE.fullmatch(created_at):
        raise BackupError("invalid_manifest_timestamp")
    try:
        datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise BackupError("invalid_manifest_timestamp") from None

    volumes = obj["volumes"]
    if type(volumes) is not list:
        raise BackupError("invalid_manifest_volumes")
    for item in volumes:
        if type(item) is not dict or set(item.keys()) != VOLUME_KEYS:
            raise BackupError("invalid_manifest_volumes")
        if not isinstance(item["agent"], str) or not ID_RE.fullmatch(item["agent"]):
            raise BackupError("invalid_manifest_volumes")
        if not isinstance(item["volume"], str) or not AUTHORITY_RE.fullmatch(item["volume"]):
            raise BackupError("invalid_manifest_volumes")

    active_runs = obj["active_runs"]
    if type(active_runs) is not list:
        raise BackupError("invalid_manifest_active_runs")
    for item in active_runs:
        if type(item) is not dict or set(item.keys()) != ACTIVE_RUN_KEYS:
            raise BackupError("invalid_manifest_active_runs")
        if not isinstance(item["run_id"], str) or not ID_RE.fullmatch(item["run_id"]):
            raise BackupError("invalid_manifest_active_runs")
        if not isinstance(item["owner"], str) or not ID_RE.fullmatch(item["owner"]):
            raise BackupError("invalid_manifest_active_runs")
        if not isinstance(item["volume"], str) or not AUTHORITY_RE.fullmatch(item["volume"]):
            raise BackupError("invalid_manifest_active_runs")
        if type(item["attempt"]) is not int or not (1 <= item["attempt"] <= 100):
            raise BackupError("invalid_manifest_active_runs")
        if item["state"] not in ("running", "committing"):
            raise BackupError("invalid_manifest_active_runs")

    return obj


def cmd_backup(args):
    target = args.db
    if not isinstance(target, str) or not target.startswith("@") or len(target) < 2:
        raise BackupError("target_dsn_file_required")
    dsn_file = Path(target[1:])
    pg_env = _load_dsn_env(dsn_file)
    out_dir = _ensure_safe_dir(args.out_dir, create=True)

    ledger = control.Ledger(target, clock=None)
    try:
        with ledger.transaction(operation="inspect") as (db, _now):
            authority_id = db.authority["authority_id"] or "unbound"
            volumes = [
                {"agent": r["agent"], "volume": r["volume"]}
                for r in db.execute(
                    "SELECT agent, volume FROM agents WHERE volume IS NOT NULL ORDER BY agent"
                ).fetchall()
            ]
            active_runs = [
                {
                    "run_id": r["run_id"],
                    "owner": r["owner"],
                    "volume": r["volume"],
                    "attempt": int(r["attempt"]),
                    "state": r["state"],
                }
                for r in db.execute(
                    """SELECT run_id, owner, volume, attempt, state
                       FROM runs WHERE state IN ('running','committing') ORDER BY run_id"""
                ).fetchall()
            ]
    except control.Error as exc:
        raise BackupError(str(exc)) from None

    now_dt = datetime.now(timezone.utc)
    stamp = now_dt.strftime("%Y%m%dT%H%M%SZ")
    created_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    dump_name = f"ledger-{stamp}-{secrets.token_hex(4)}.dump"
    dump_path = out_dir / dump_name
    sha_path = out_dir / f"{dump_name}.sha256"
    manifest_path = out_dir / "manifest.json"

    argv = [
        args.pg_dump,
        "--format=custom",
        "--no-owner",
        "--no-privileges",
        "--file",
        str(dump_path),
    ]
    try:
        proc = subprocess.run(
            argv,
            env=pg_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        dump_path.unlink(missing_ok=True)
        raise BackupError("pg_dump_failed") from None

    if proc.returncode != 0 or not dump_path.is_file():
        dump_path.unlink(missing_ok=True)
        raise BackupError("pg_dump_failed")

    _chmod_private(dump_path)
    dump_sha256, dump_bytes = _sha256_file(dump_path)

    manifest = validate_manifest({
        "authority_id": authority_id,
        "dump_file": dump_name,
        "dump_sha256": dump_sha256,
        "created_at": created_at,
        "volumes": volumes,
        "active_runs": active_runs,
    })

    _write_private_atomic(sha_path, f"{dump_sha256}  {dump_name}\n".encode("ascii"))
    _write_private_atomic(
        manifest_path,
        (json.dumps(manifest, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8"),
    )

    return {
        "ok": True,
        "authority_id": authority_id,
        "manifest": str(manifest_path),
        "dump_file": dump_name,
        "dump_sha256": dump_sha256,
        "dump_bytes": dump_bytes,
        "volume_count": len(volumes),
        "active_run_count": len(active_runs),
    }


def cmd_verify(args):
    manifest_path = args.manifest
    _ensure_safe_file(manifest_path, single_link=True)
    info = manifest_path.lstat()
    if info.st_size > MAX_MANIFEST_BYTES:
        raise BackupError("manifest_too_large")
    try:
        raw = manifest_path.read_bytes()
        obj = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except BackupError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BackupError("invalid_manifest_json") from None

    manifest = validate_manifest(obj)
    dump_path = manifest_path.parent / manifest["dump_file"]
    _ensure_safe_file(dump_path, single_link=True)
    if dump_path.resolve().parent != manifest_path.resolve().parent:
        raise BackupError("invalid_dump_file")

    actual_sha256, dump_bytes = _sha256_file(dump_path)
    if not hmac.compare_digest(actual_sha256, manifest["dump_sha256"]):
        raise BackupError("dump_hash_mismatch")

    sha_sidecar = manifest_path.parent / f"{manifest['dump_file']}.sha256"
    if os.path.lexists(sha_sidecar):
        _ensure_safe_file(sha_sidecar, single_link=True)
        sidecar_text = sha_sidecar.read_text(encoding="ascii").strip()
        parts = sidecar_text.split()
        if len(parts) != 2 or parts[1] != manifest["dump_file"] or not hmac.compare_digest(parts[0], actual_sha256):
            raise BackupError("sha256_sidecar_mismatch")

    return {
        "valid": True,
        "authority_id": manifest["authority_id"],
        "dump_file": manifest["dump_file"],
        "dump_sha256": actual_sha256,
        "dump_bytes": dump_bytes,
        "volume_count": len(manifest["volumes"]),
        "active_run_count": len(manifest["active_runs"]),
    }


def cmd_reconcile(args):
    target = args.db
    if not isinstance(target, str) or not target.startswith("@") or len(target) < 2:
        raise BackupError("target_dsn_file_required")
    _ensure_safe_file(Path(target[1:]))
    for inv in args.inventory:
        _ensure_safe_file(inv)

    ledger = control.Ledger(target, clock=None)
    cli = control.parser()
    steps = []
    resumed = False

    def run_step(step_args):
        return ledger.admin(cli.parse_args(["--db", target, *step_args]))

    # Step 1: fence-restore (rotates authority_id, sets held=TRUE, restore_pending=TRUE)
    try:
        fence_res = run_step(["fence-restore", "--previous-authority", args.previous_authority])
        steps.append({
            "step": "fence-restore",
            "ok": True,
            "ready": bool(fence_res.get("ready")),
            "restore_pending": bool(fence_res.get("restore_pending")),
        })
    except control.Error as exc:
        steps.append({"step": "fence-restore", "ok": False, "error": str(exc)})
        return {"ready": False, "previous_authority": args.previous_authority, "steps": steps}, 1

    # Step 2: resume-dispatch --reconciled --inventory ...
    resume_argv = ["resume-dispatch", "--reconciled"]
    for inv in args.inventory:
        resume_argv.extend(["--inventory", str(inv)])
    try:
        resume_res = run_step(resume_argv)
        resumed = True
        steps.append({
            "step": "resume-dispatch",
            "ok": True,
            "ready": bool(resume_res.get("ready")),
            "restore_pending": bool(resume_res.get("restore_pending")),
        })
    except control.Error as exc:
        steps.append({"step": "resume-dispatch", "ok": False, "error": str(exc)})
        return {"ready": False, "previous_authority": args.previous_authority, "steps": steps}, 1

    # Step 3: ready
    try:
        ready_res = run_step(["ready"])
        is_ready = bool(ready_res.get("ready"))
        steps.append({
            "step": "ready",
            "ok": is_ready,
            "ready": is_ready,
            "production": bool(ready_res.get("production")),
            "restore_pending": bool(ready_res.get("restore_pending")),
        })
        if not is_ready:
            re_held = False
            try:
                run_step(["hold-dispatch"])
                re_held = True
            except control.Error:
                pass
            return {
                "ready": False,
                "previous_authority": args.previous_authority,
                "re_held": re_held,
                "steps": steps,
            }, 1
    except control.Error as exc:
        re_held = False
        if resumed:
            try:
                run_step(["hold-dispatch"])
                re_held = True
            except control.Error:
                pass
        steps.append({"step": "ready", "ok": False, "error": str(exc)})
        return {
            "ready": False,
            "previous_authority": args.previous_authority,
            "re_held": re_held,
            "steps": steps,
        }, 1

    return {"ready": True, "previous_authority": args.previous_authority, "steps": steps}, 0


def build_parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = cli.add_subparsers(dest="command", required=True)

    backup_cmd = sub.add_parser("backup", allow_abbrev=False)
    backup_cmd.add_argument("--db", required=True, help="@path to PostgreSQL DSN file")
    backup_cmd.add_argument("--out-dir", required=True, type=Path, help="output directory for dump and manifest")
    backup_cmd.add_argument("--pg-dump", default="pg_dump", help="pg_dump executable path or name")

    verify_cmd = sub.add_parser("verify", allow_abbrev=False)
    verify_cmd.add_argument("--manifest", required=True, type=Path, help="path to manifest.json")

    reconcile_cmd = sub.add_parser("reconcile", allow_abbrev=False)
    reconcile_cmd.add_argument("--db", required=True, help="@path to PostgreSQL DSN file")
    reconcile_cmd.add_argument("--previous-authority", required=True, help="previous 32-hex authority ID or 'unbound'")
    reconcile_cmd.add_argument("--inventory", action="append", default=[], type=Path,
                               help="worker inventory JSON (repeatable, one per pinned volume)")
    return cli


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "posix":
        os.umask(0o077)
    args = build_parser().parse_args(argv)
    try:
        if args.command == "backup":
            result = cmd_backup(args)
            code = 0
        elif args.command == "verify":
            result = cmd_verify(args)
            code = 0
        elif args.command == "reconcile":
            result, code = cmd_reconcile(args)
        else:
            raise BackupError("unknown_command")
    except BackupError as exc:
        print(json.dumps({"error": str(exc)}, separators=(",", ":")), file=sys.stderr)
        return 1
    except OSError:
        print('{"error":"io_error"}', file=sys.stderr)
        return 1

    print(json.dumps(result, separators=(",", ":")))
    return code


if __name__ == "__main__":
    sys.exit(main())
