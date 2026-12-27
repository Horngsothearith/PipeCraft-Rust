"""Local-only checks. Return aggregate counts and fixed errors without job or user details."""
import argparse
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys

import control


def _expires_within(cert_path, seconds):
    openssl = shutil.which("openssl") or "openssl"
    return subprocess.run(
        [openssl, "x509", "-in", str(cert_path), "-noout", "-checkend", str(seconds)],
        capture_output=True,
        timeout=3,
    ).returncode != 0


def check(role):
    # No unauthenticated HTTP readiness endpoint on the API or console.
    with socket.create_connection(("127.0.0.1", {"api": 9443, "console": 8443}[role]), timeout=2):
        pass
    cert = Path("/control/server.pem")
    if _expires_within(cert, 0):
        raise RuntimeError("certificate")
    expires_soon = _expires_within(cert, 30 * 86400)
    ledger = control.Ledger("@/control/ledger.dsn")
    with ledger.transaction() as (db, now):
        authority = getattr(db, "authority", None) or {}
        dispatch_held = bool(authority.get("held", False))
        restore_pending = bool(authority.get("restore_pending", False))
        row = db.execute("""
            SELECT COUNT(*) FILTER (WHERE state='queued' AND due<=?) AS due,
                   COUNT(*) FILTER (WHERE state='running' AND expires<=?) AS overdue_leases,
                   COUNT(*) FILTER (WHERE state='committing') AS committing,
                   MIN(due) FILTER (WHERE state='queued' AND due<=?) AS oldest_due
            FROM runs WHERE state IN ('queued','running','committing')
        """, (now, now, now)).fetchone()
        oldest_grant = db.execute("""
            SELECT MIN(e.at) AS since FROM events e JOIN runs r ON r.run_id=e.run_id
            WHERE r.state='committing' AND e.action='committing'
        """).fetchone()["since"]
        online = db.execute("""
            SELECT COUNT(*) AS n FROM agents WHERE enabled=1 AND draining=0 AND last_seen>=?
        """, (now - 60,)).fetchone()["n"]
        expiring = db.execute("""
            SELECT COUNT(*) AS n FROM release_catalog WHERE enabled=1 AND expires<=?
        """, (now + 7 * 86400,)).fetchone()["n"]
        # Health checks must not call tick or issue permits.
        return {
            "ready": True,
            "role": role,
            "tls_expires_within_30d": expires_soon,
            "dispatch_held": dispatch_held,
            "restore_pending": restore_pending,
            "queue_age_s": int(now - (row["oldest_due"] or now)),
            "due": row["due"],
            "overdue_leases": row["overdue_leases"],
            "online_workers": online,
            "committing": row["committing"],
            "oldest_grant_s": int(now - (oldest_grant or now)),
            "approvals_expiring_within_7d": expiring,
        }


def format_prometheus(data):
    role = data.get("role", "unknown")
    if role not in ("api", "console"):
        role = "unknown"
    labels = f'{{role="{role}"}}'
    lines = [
        "# TYPE pipecraft_ready gauge",
        f"pipecraft_ready{labels} {1 if data.get('ready') else 0}",
    ]
    if not data.get("ready"):
        return "\n".join(lines) + "\n"
    metrics = (
        ("pipecraft_tls_expires_within_30d", 1 if data.get("tls_expires_within_30d") else 0),
        ("pipecraft_dispatch_held", 1 if data.get("dispatch_held") else 0),
        ("pipecraft_restore_pending", 1 if data.get("restore_pending") else 0),
        ("pipecraft_queue_age_seconds", int(data.get("queue_age_s", 0))),
        ("pipecraft_runs_due", int(data.get("due", 0))),
        ("pipecraft_leases_overdue", int(data.get("overdue_leases", 0))),
        ("pipecraft_workers_online", int(data.get("online_workers", 0))),
        ("pipecraft_runs_committing", int(data.get("committing", 0))),
        ("pipecraft_oldest_grant_seconds", int(data.get("oldest_grant_s", 0))),
        ("pipecraft_approvals_expiring_within_7d", int(data.get("approvals_expiring_within_7d", 0))),
    )
    for name, value in metrics:
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name}{labels} {value}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("role", choices=("api", "console"))
    parser.add_argument("--prometheus", action="store_true")
    raw_args = sys.argv[1:] if argv is None else list(argv)
    want_prom = "--prometheus" in raw_args
    try:
        args = parser.parse_args(raw_args)
        data = check(args.role)
        if args.prometheus:
            sys.stdout.write(format_prometheus(data))
        else:
            print(json.dumps(data))
        return 0
    except (Exception, SystemExit):
        if want_prom:
            role = "api" if "api" in raw_args else ("console" if "console" in raw_args else "unknown")
            sys.stdout.write(format_prometheus({"ready": False, "role": role}))
        else:
            print(json.dumps({"ready": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
