"""Enroll once and queue one synthetic job by reference. Never mount private artifacts here."""
import json
import os
from pathlib import Path
import subprocess
import sys


def admin(*args):
    return json.loads(subprocess.check_output(
        [sys.executable, "-B", "control.py", "--db", "@/control/ledger.dsn", *args]))


def enroll():
    volume = Path("/control/worker.volume").read_text()
    marker = Path("/control/enrolled")
    if marker.exists():
        # A lost ledger is not a clean installation. Never replace, re-enable
        # or rotate a worker or CI identity on a normal restart.
        workers = admin("agents")
        if marker.read_text() != volume or not any(
                w["agent"] == "docker-01" and w["volume"] == volume for w in workers):
            sys.exit("Ledger and enrollment do not match. Reconcile before dispatch.")
        return
    admin("allow-ci", "--runtime", "csv-v1", "--client-cert", "/control/ci.crt")
    admin("allow", "--agent", "docker-01", "--volume", volume, "--client-cert", "/control/worker.crt")
    marker.write_text(volume)


def seed():
    marker = Path("/control/seeded")
    if marker.exists():
        if admin("show", "--run-id", "first-run")["digest"] != marker.read_text():
            sys.exit("Unexpected sample run. Reconcile before dispatch.")
        return
    release, = [r for r in admin("releases")
                if (r["tenant"], r["environment"], r["pool"], r["binding"], r["release_id"])
                == ("demo", "qa", "default", "v1", "orders-v1")]
    digest = release["digest"]
    admin("register-job", "--job-id", "orders", "--name", "Order routing", "--digest", digest, "--os", "linux")
    admin("enqueue", "--run-id", "first-run", "--digest", digest, "--os", "linux")
    marker.write_text(digest)


if __name__ == "__main__":
    os.umask(0o077)
    {"enroll": enroll, "seed": seed}[sys.argv[1]]()
