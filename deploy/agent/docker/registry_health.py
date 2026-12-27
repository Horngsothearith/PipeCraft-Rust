"""Local-only Private Registry checks. Return aggregate counts and fixed errors only."""
import argparse
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys

import private_registry


def _expires_within(cert_path, seconds):
    openssl = shutil.which("openssl") or "openssl"
    return subprocess.run(
        [openssl, "x509", "-in", str(cert_path), "-noout", "-checkend", str(seconds)],
        capture_output=True,
        timeout=3,
    ).returncode != 0


def check(root="/registry", cert="/tls/server.pem", host="127.0.0.1", port=9444, check_socket=True):
    if check_socket:
        with socket.create_connection((host, port), timeout=2):
            pass
    cert_path = Path(cert)
    if _expires_within(cert_path, 0):
        raise RuntimeError("certificate")
    expires_soon = _expires_within(cert_path, 30 * 86400)
    reg = private_registry.Registry(root)
    integrity = reg.verify_integrity()
    with reg.transaction() as (db, now):
        token_count = db.execute(
            "SELECT COUNT(*) AS n FROM principals WHERE auth='token' AND enabled=1"
        ).fetchone()["n"]
        conn_count = db.execute(
            "SELECT COUNT(*) AS n FROM releases WHERE has_connections=1"
        ).fetchone()["n"]
        expiring = db.execute(
            "SELECT COUNT(*) AS n FROM approvals WHERE expires<=?",
            (now + 7 * 86400,),
        ).fetchone()["n"]
    if not integrity["ok"] or token_count > 0 or conn_count > 0:
        raise RuntimeError("registry_invariant")
    return {
        "ready": True,
        "tls_expires_within_30d": expires_soon,
        "integrity_ok": True,
        "releases": int(integrity["releases"]),
        "approvals": int(integrity["approvals"]),
        "token_principals_enabled": int(token_count),
        "releases_with_connections": int(conn_count),
        "approvals_expiring_within_7d": int(expiring),
    }


def format_prometheus(data):
    lines = [
        "# TYPE pipecraft_registry_ready gauge",
        f"pipecraft_registry_ready {1 if data.get('ready') else 0}",
    ]
    if not data.get("ready"):
        return "\n".join(lines) + "\n"
    metrics = (
        ("pipecraft_registry_tls_expires_within_30d", 1 if data.get("tls_expires_within_30d") else 0),
        ("pipecraft_registry_integrity_ok", 1 if data.get("integrity_ok") else 0),
        ("pipecraft_registry_releases", int(data.get("releases", 0))),
        ("pipecraft_registry_approvals", int(data.get("approvals", 0))),
        ("pipecraft_registry_token_principals_enabled", int(data.get("token_principals_enabled", 0))),
        ("pipecraft_registry_releases_with_connections", int(data.get("releases_with_connections", 0))),
        ("pipecraft_registry_approvals_expiring_within_7d", int(data.get("approvals_expiring_within_7d", 0))),
    )
    for name, value in metrics:
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {value}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prometheus", action="store_true")
    raw_args = sys.argv[1:] if argv is None else list(argv)
    want_prom = "--prometheus" in raw_args
    try:
        args = parser.parse_args(raw_args)
        data = check()
        if args.prometheus:
            sys.stdout.write(format_prometheus(data))
        else:
            print(json.dumps(data))
        return 0
    except (Exception, SystemExit):
        if want_prom:
            sys.stdout.write(format_prometheus({"ready": False}))
        else:
            print(json.dumps({"ready": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
