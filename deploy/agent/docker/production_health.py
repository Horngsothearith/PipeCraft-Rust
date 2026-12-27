"""Local-only checks. Return aggregate counts and fixed errors without job or user details."""
import json
from pathlib import Path
import socket
import subprocess
import sys

import control


def check(role):
    # No unauthenticated HTTP readiness endpoint on the API or console.
    with socket.create_connection(("127.0.0.1", {"api": 9443, "console": 8443}[role]), timeout=2):
        pass
    cert = Path("/control/server.pem")

    def expires(seconds):
        return subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(seconds)],
                              capture_output=True, timeout=3).returncode != 0

    if expires(0):
        raise RuntimeError("certificate")
    expires_soon = expires(30 * 86400)
    ledger = control.Ledger("@/control/ledger.dsn")
    with ledger.transaction() as (db, now):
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
        return {"ready": True, "role": role, "tls_expires_within_30d": expires_soon,
                "queue_age_s": int(now - (row["oldest_due"] or now)), "due": row["due"],
                "overdue_leases": row["overdue_leases"], "online_workers": online,
                "committing": row["committing"], "oldest_grant_s": int(now - (oldest_grant or now)),
                "approvals_expiring_within_7d": expiring}


if __name__ == "__main__":
    try:
        print(json.dumps(check(sys.argv[1])))
    except Exception:
        print(json.dumps({"ready": False}))
        sys.exit(1)
