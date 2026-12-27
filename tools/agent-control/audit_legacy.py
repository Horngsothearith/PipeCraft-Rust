#!/usr/bin/env python3
"""Offline legacy secret, artifact, and SQLite control-plane audit tool.

Scans local workspaces, legacy SQLite control databases, and release/bundle
directories without following symlinks, without modifying targets, and without
ever printing raw secret values.

Exit codes:
  0  Clean (no findings)
  2  Findings detected
  1  Operational error
"""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys


MAX_SCAN_BYTES = 16 * 1024 * 1024
FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

PEM_PRIVATE_KEY_RE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.IGNORECASE,
)
USER_TOKEN_RE = re.compile(rb"\bpcu_[a-fA-F0-9]{32,}\b")
BEARER_TOKEN_RE = re.compile(rb"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{16,})")

KV_PASSWORD_RE = re.compile(
    r"(?i)\b(?:password|pwd)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|\{([^}]*)\}|([^\s;,\"'&]+))"
)
URI_CRED_RE = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|odbc|redis|mongodb(?:\+srv)?|amqps?|https?)://"
    r"([^/\s:@\"'<>\\]+):([^/\s@\"'<>\\]+)@"
)
JSON_DPAPI_FALLBACK_RE = re.compile(
    r"(?i)\"(protected[_-]?password)\"\s*:\s*\"([^\"]+)\""
)
JSON_PLAIN_FALLBACK_RE = re.compile(
    r"(?i)\"(plain[_-]?password|password|passwd|pwd|db[_-]?password|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|connection[_-]?string)\"\s*:\s*\"([^\"]+)\""
)

ENV_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|pwd|pass|secret|token|api_?key|private_?key|"
    r"client_?secret|dsn|database_?url|conn(?:ection)?_?str(?:ing)?|pgpassword|"
    r"auth_?token|bearer|credential)(?:$|_)"
)
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

IGNORED_SECRET_KEYS = frozenset({"passwordenv", "pwdenv"})
PLAIN_SECRET_KEYS = frozenset({
    "plainpassword",
    "password",
    "passwd",
    "pwd",
    "dbpassword",
    "secret",
    "clientsecret",
    "apikey",
    "accesstoken",
    "authtoken",
    "bearertoken",
    "privatekey",
    "connectionstring",
    "connstr",
})
PLACEHOLDER_VALUES = frozenset({
    "",
    "[redacted]",
    "redacted",
    "changeme",
    "change_me",
    "replace_me",
    "replaceme",
    "example",
    "none",
    "null",
})


class AuditError(RuntimeError):
    """Fixed error code surfaced on operational failure."""


def _is_reparse_or_symlink(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return True
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def _ensure_safe_path(path, *, expect_dir=False, expect_file=False):
    if not path.exists() and not os.path.lexists(path):
        raise AuditError("path_not_found")
    if _is_reparse_or_symlink(path):
        raise AuditError("symlink_not_allowed")
    info = path.lstat()
    if expect_dir and not stat.S_ISDIR(info.st_mode):
        raise AuditError("expected_directory")
    if expect_file and not stat.S_ISREG(info.st_mode):
        raise AuditError("expected_regular_file")
    return info


def _normalize_key(key):
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_placeholder(val):
    cleaned = val.strip()
    if not cleaned:
        return True
    lower = cleaned.lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    if (cleaned.startswith("<") and cleaned.endswith(">")) or (
        cleaned.startswith("${") and cleaned.endswith("}")
    ) or (cleaned.startswith("$(") and cleaned.endswith(")")):
        return True
    return False


def _strip_env_quotes(raw):
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    # Strip trailing unquoted inline comment.
    hash_idx = text.find(" #")
    if hash_idx != -1:
        text = text[:hash_idx].rstrip()
    return text


def _is_env_file(name):
    lower = name.lower()
    return lower == ".env" or lower.startswith(".env.") or lower.endswith(".env")


def _is_conn_json_file(name):
    lower = name.lower()
    return lower == "connections.json" or lower.endswith(".db.json")


def _is_flow_or_ctx_file(name):
    lower = name.lower()
    return lower.endswith(".flow.json") or lower.endswith(".ctx.txt")


class Auditor:
    def __init__(self):
        self.findings = []
        self._seen = set()
        self.skipped_symlinks = 0
        self.skipped_large_files = 0
        self.files_scanned = 0

    def add(self, severity, category, path, field, count=None):
        key = (severity, category, path, field)
        if key in self._seen:
            return
        self._seen.add(key)
        item = {
            "severity": severity,
            "category": category,
            "path": path,
            "field": field,
        }
        if count is not None:
            item["count"] = int(count)
        self.findings.append(item)

    def _scan_embedded_text(self, text, rel_path):
        for match in KV_PASSWORD_RE.finditer(text):
            val = next((g for g in match.groups() if g is not None), "")
            if not _is_placeholder(val):
                self.add("high", "embedded_credential", rel_path, "kv_password")
                break
        for match in URI_CRED_RE.finditer(text):
            pwd = match.group(2)
            if not _is_placeholder(pwd):
                self.add("high", "embedded_credential", rel_path, "uri_credentials")
                break

    def _scan_bytes_common(self, data, rel_path):
        if PEM_PRIVATE_KEY_RE.search(data):
            self.add("high", "private_key_material", rel_path, "pem_private_key")
        if USER_TOKEN_RE.search(data):
            self.add("high", "user_token", rel_path, "pcu_token")
        for match in BEARER_TOKEN_RE.finditer(data):
            tok = match.group(1)
            if tok.lower() not in (b"redacted", b"placeholder"):
                self.add("high", "bearer_token", rel_path, "authorization_bearer")
                break

    def _scan_json_obj(self, obj, rel_path, prefix="", *, check_embedded=False):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if not isinstance(k, str):
                    continue
                field_path = f"{prefix}.{k}" if prefix else k
                norm = _normalize_key(k)
                if norm not in IGNORED_SECRET_KEYS:
                    if norm == "protectedpassword" and self._has_secret_value(v):
                        self.add("high", "dpapi_protected_password", rel_path, field_path)
                    elif norm in PLAIN_SECRET_KEYS and self._has_secret_value(v):
                        self.add("high", "plaintext_password", rel_path, field_path)
                self._scan_json_obj(v, rel_path, field_path, check_embedded=check_embedded)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                field_path = f"{prefix}[{idx}]"
                self._scan_json_obj(item, rel_path, field_path, check_embedded=check_embedded)
        elif isinstance(obj, str) and check_embedded:
            self._scan_embedded_text(obj, rel_path)

    @staticmethod
    def _has_secret_value(value):
        if value is None or value is False:
            return False
        if isinstance(value, str):
            return not _is_placeholder(value)
        if isinstance(value, (dict, list)):
            return bool(value)
        return True

    def _scan_env_text(self, text, rel_path):
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = ENV_LINE_RE.match(stripped)
            if not match:
                continue
            key, raw_val = match.group(1), match.group(2)
            val = _strip_env_quotes(raw_val)
            if ENV_SECRET_KEY_RE.search(key) and not _is_placeholder(val):
                self.add("high", "env_secret", rel_path, key)

    def _scan_file(self, path, rel_path, *, is_bundle=False):
        name = path.name
        lower = name.lower()

        if is_bundle and lower == "connections.json":
            self.add("high", "bundled_connections", rel_path, "connections.json")
        if lower.endswith(".token"):
            self.add("high", "token_file", rel_path, "file")

        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            return
        if info.st_size > MAX_SCAN_BYTES:
            self.skipped_large_files += 1
            return

        data = path.read_bytes()
        self.files_scanned += 1
        self._scan_bytes_common(data, rel_path)

        text = None
        if _is_conn_json_file(name):
            text = data.decode("utf-8-sig", errors="replace")
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                for m in JSON_DPAPI_FALLBACK_RE.finditer(text):
                    if not _is_placeholder(m.group(2)):
                        self.add("high", "dpapi_protected_password", rel_path, m.group(1))
                for m in JSON_PLAIN_FALLBACK_RE.finditer(text):
                    if not _is_placeholder(m.group(2)):
                        self.add("high", "plaintext_password", rel_path, m.group(1))
                self._scan_embedded_text(text, rel_path)
            else:
                self._scan_json_obj(parsed, rel_path, check_embedded=True)
        elif _is_flow_or_ctx_file(name):
            text = data.decode("utf-8-sig", errors="replace")
            self._scan_embedded_text(text, rel_path)
            if lower.endswith(".flow.json"):
                try:
                    parsed = json.loads(text)
                except (ValueError, RecursionError):
                    for m in JSON_DPAPI_FALLBACK_RE.finditer(text):
                        if not _is_placeholder(m.group(2)):
                            self.add("high", "dpapi_protected_password", rel_path, m.group(1))
                    for m in JSON_PLAIN_FALLBACK_RE.finditer(text):
                        if not _is_placeholder(m.group(2)):
                            self.add("high", "plaintext_password", rel_path, m.group(1))
                else:
                    self._scan_json_obj(parsed, rel_path, check_embedded=True)
        elif _is_env_file(name):
            text = data.decode("utf-8-sig", errors="replace")
            self._scan_env_text(text, rel_path)
            self._scan_embedded_text(text, rel_path)

    def scan_directory(self, root, *, is_bundle=False):
        root = Path(root)
        _ensure_safe_path(root, expect_dir=True)
        root_abs = root.absolute()
        for dirpath, dirnames, filenames in os.walk(root_abs, followlinks=False):
            current = Path(dirpath)
            safe_dirs = []
            for dname in sorted(dirnames):
                dpath = current / dname
                if _is_reparse_or_symlink(dpath):
                    self.skipped_symlinks += 1
                    continue
                safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            for fname in sorted(filenames):
                fpath = current / fname
                if _is_reparse_or_symlink(fpath):
                    self.skipped_symlinks += 1
                    continue
                rel = fpath.relative_to(root_abs).as_posix()
                if is_bundle:
                    rel_display = f"{root.name}/{rel}" if root.name else rel
                else:
                    rel_display = rel
                self._scan_file(fpath, rel_display, is_bundle=is_bundle)

    def scan_sqlite(self, db_path):
        db_path = Path(db_path)
        _ensure_safe_path(db_path, expect_file=True)
        display_path = str(db_path)
        uri = db_path.absolute().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                db.execute("PRAGMA query_only=ON")
                tables = {
                    row[0]
                    for row in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if "agents" in tables:
                    cols = {
                        row[1] for row in db.execute("PRAGMA table_info(agents)").fetchall()
                    }
                    if {"enabled", "auth"}.issubset(cols):
                        count = db.execute(
                            "SELECT COUNT(*) FROM agents WHERE enabled=1 AND auth='token'"
                        ).fetchone()[0]
                        if count:
                            self.add("high", "sqlite_token_agent", display_path, "agents.auth", count=count)
                if "schedules" in tables:
                    cols = {
                        row[1] for row in db.execute("PRAGMA table_info(schedules)").fetchall()
                    }
                    if "enabled" in cols:
                        count = db.execute(
                            "SELECT COUNT(*) FROM schedules WHERE enabled=1"
                        ).fetchone()[0]
                        if count:
                            self.add("medium", "sqlite_enabled_schedule", display_path, "schedules.enabled", count=count)
                if "runs" in tables:
                    cols = {
                        row[1] for row in db.execute("PRAGMA table_info(runs)").fetchall()
                    }
                    if "state" in cols:
                        for state, count in db.execute(
                            "SELECT state, COUNT(*) FROM runs WHERE state IN ('running','committing') GROUP BY state"
                        ).fetchall():
                            if count:
                                sev = "high" if state == "committing" else "medium"
                                self.add(sev, "sqlite_active_run", display_path, f"runs.state={state}", count=count)
                if "system_secrets" in tables:
                    cols = {
                        row[1] for row in db.execute("PRAGMA table_info(system_secrets)").fetchall()
                    }
                    if "secret_value" in cols:
                        count = db.execute(
                            "SELECT COUNT(*) FROM system_secrets WHERE secret_value IS NOT NULL AND TRIM(secret_value) != ''"
                        ).fetchone()[0]
                        if count:
                            self.add("high", "sqlite_stored_secret", display_path, "system_secrets.secret_value", count=count)
                if "artifacts" in tables:
                    cols = {
                        row[1] for row in db.execute("PRAGMA table_info(artifacts)").fetchall()
                    }
                    if "has_connections" in cols:
                        count = db.execute(
                            "SELECT COUNT(*) FROM artifacts WHERE has_connections=1"
                        ).fetchone()[0]
                        if count:
                            self.add("high", "sqlite_bundled_connections", display_path, "artifacts.has_connections", count=count)
        except sqlite3.Error:
            raise AuditError("sqlite_read_failed") from None

    def report(self):
        summary = {"high": 0, "medium": 0, "low": 0}
        for item in self.findings:
            summary[item["severity"]] = summary.get(item["severity"], 0) + 1
        return {
            "clean": not self.findings,
            "finding_count": len(self.findings),
            "summary": summary,
            "files_scanned": self.files_scanned,
            "skipped_symlinks": self.skipped_symlinks,
            "skipped_large_files": self.skipped_large_files,
            "findings": self.findings,
        }


def build_parser():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--workspace", action="append", default=[], type=Path,
                     help="workspace directory to scan recursively (repeatable)")
    cli.add_argument("--sqlite-db", action="append", default=[], type=Path,
                     help="legacy SQLite control.db to inspect read-only (repeatable)")
    cli.add_argument("--bundle-dir", action="append", default=[], type=Path,
                     help="release/bundle directory to scan (repeatable)")
    cli.add_argument("--json", action="store_true", help="emit JSON output")
    return cli


def format_text(report):
    lines = []
    if report["clean"]:
        lines.append("CLEAN: 0 findings")
    else:
        s = report["summary"]
        lines.append(
            f"FINDINGS: {report['finding_count']} "
            f"(high={s['high']}, medium={s['medium']}, low={s['low']})"
        )
        for item in report["findings"]:
            count_suffix = f" count={item['count']}" if "count" in item else ""
            lines.append(
                f"[{item['severity'].upper()}] {item['category']} "
                f"path={item['path']} field={item['field']}{count_suffix}"
            )
    if report["skipped_symlinks"]:
        lines.append(f"NOTE: skipped_symlinks={report['skipped_symlinks']}")
    if report["skipped_large_files"]:
        lines.append(f"NOTE: skipped_large_files={report['skipped_large_files']}")
    return "\n".join(lines)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    if not (args.workspace or args.sqlite_db or args.bundle_dir):
        print('{"error":"no_scan_target"}', file=sys.stderr)
        return 1
    auditor = Auditor()
    try:
        for ws in args.workspace:
            auditor.scan_directory(ws, is_bundle=False)
        for bundle in args.bundle_dir:
            auditor.scan_directory(bundle, is_bundle=True)
        for db in args.sqlite_db:
            auditor.scan_sqlite(db)
    except AuditError as exc:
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

    report = auditor.report()
    if args.json:
        print(json.dumps(report, separators=(",", ":")))
    else:
        print(format_text(report))
    return 0 if report["clean"] else 2


if __name__ == "__main__":
    sys.exit(main())
