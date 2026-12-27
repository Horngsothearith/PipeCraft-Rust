"""Provision the local example once. No host certificates or private signing keys required."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


STATE = Path("/state")
CONTROL = Path("/control")
DB = CONTROL / "control.db"
NODE = "docker-01"
CONFIG = STATE / "agent.json"


def run(*args):
    return subprocess.check_output(args, text=True)


def admin(*args):
    return json.loads(run(sys.executable, "-B", "control.py", "--db", DB, *args))


def certificate(name, cert, key, *options):
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-config", "/dev/null", "-days", "365", "-subj", f"/CN={name}",
        "-out", cert, "-keyout", key, *options)


def bootstrap():
    # The private CA and both signing keys live only in setup's temporary filesystem.
    ca = CONTROL / "ca.pem"
    certificate("PipeCraft local CA", ca, "/tmp/ca.key",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    leaf = ["-CA", ca, "-CAkey", "/tmp/ca.key", "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature"]
    certificate("control", CONTROL / "server.pem", CONTROL / "server.key", *leaf,
                "-addext", "extendedKeyUsage=serverAuth",
                "-addext", "subjectAltName=DNS:control,DNS:localhost,IP:127.0.0.1")
    certificate(NODE, "/tmp/client.crt", "/tmp/client.key", *leaf,
                "-addext", "extendedKeyUsage=clientAuth")

    node = json.loads(run("pipecraft-agent", "init", "--root", STATE, "--agent", NODE,
                          "--endpoint", "https://control:9443"))
    trust = STATE / "trust"
    shutil.copyfile(ca, trust / "ca.pem")
    (trust / "client.pem").write_bytes(Path("/tmp/client.crt").read_bytes() +
                                       Path("/tmp/client.key").read_bytes())
    for role in ("release", "approval"):
        run("pipecraft-agent", "keygen", "--private", f"/tmp/{role}.key",
            "--public", trust / f"{role}.pub")
    digest = json.loads(run("pipecraft-agent", "pack", "--config", CONFIG,
                            "--project", "/app/project.flow.json", "--key", "/tmp/release.key"))["digest"]
    run("pipecraft-agent", "approve", "--config", CONFIG, "--digest", digest,
        "--key", "/tmp/approval.key", "--ttl-seconds", str(365 * 86400))
    run("pipecraft-agent", "check", "--config", CONFIG, "--digest", digest)

    (CONTROL / "operator.token").write_text(secrets.token_hex(32) + "\n")
    admin("allow", "--agent", NODE, "--volume", node["volume"], "--client-cert", "/tmp/client.crt")
    admin("register-job", "--job-id", "orders", "--name", "Order routing", "--digest", digest, "--os", "linux")
    admin("enqueue", "--run-id", "first-run", "--digest", digest, "--os", "linux")
    (CONTROL / "initialized").write_text(node["volume"])
    print("Enrolled docker-01 and queued first-run.")


def main():
    os.umask(0o077)
    if not any(STATE.iterdir()) and not any(CONTROL.iterdir()):
        bootstrap()
        return

    # Never replace a missing volume, re-enable a revoked agent or enqueue on restart.
    required = [CONFIG, STATE / "volume.id", DB, CONTROL / "initialized", CONTROL / "operator.token",
                CONTROL / "server.pem", CONTROL / "server.key", CONTROL / "ca.pem"]
    required.extend(STATE / "trust" / name for name in ("ca.pem", "client.pem", "release.pub", "approval.pub"))
    if not all(p.is_file() for p in required):
        sys.exit("Incomplete PipeCraft volumes. Restore the matching agent and control volumes.")
    volume = (STATE / "volume.id").read_text()
    if (CONTROL / "initialized").read_text() != volume or not any(
            row["agent"] == NODE and row["volume"] == volume for row in admin("agents")):
        sys.exit("Agent and control volumes do not match. Refusing to re-enroll.")
    print("Reusing the existing PipeCraft volumes.")


if __name__ == "__main__":
    main()
