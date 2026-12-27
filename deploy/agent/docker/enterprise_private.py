"""Offline bootstrap and isolated private release roles for the synthetic Compose example."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


def agent(*args):
    return subprocess.check_output(["pipecraft-agent", *args])


def certificate(name, cert, key, *options):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-noenc", "-config", "/dev/null", "-days", "365", "-subj", f"/CN={name}",
                    "-out", cert, "-keyout", key, *options], check=True)


def provision():
    # Run with no network. Private keys for the demonstration are generated
    # locally and kept on separate volumes. The CA key dies with the tmpfs.
    control = Path("/control")
    console = Path("/console")
    state = Path("/state")
    pg = Path("/pg-init")
    roots = [control, console, state, pg, Path("/signer"), Path("/approver"), Path("/ci")]
    if any(any(root.iterdir()) for root in roots):
        required = [control / "worker.volume", state / "volume.id", control / "ledger.dsn",
                    console / "ledger.dsn", console / "operator.token", pg / "postgres.password",
                    Path("/ci/trust/ci.pem"), Path("/signer/private.key"), Path("/approver/private.key")]
        if not all(p.is_file() for p in required) or (
                control / "worker.volume").read_bytes() != (state / "volume.id").read_bytes():
            sys.exit("Partial or mismatched volumes. Restore the matching deployment before starting.")
        return

    ca = control / "ca.pem"
    certificate("PipeCraft pilot CA", ca, "/tmp/ca.key",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    leaf = ["-CA", ca, "-CAkey", "/tmp/ca.key", "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature"]
    for root, host, san in [(control, "control", "DNS:control"),
                            (console, "console", "DNS:console,DNS:localhost,IP:127.0.0.1")]:
        certificate(host, root / "server.pem", root / "server.key", *leaf,
                    "-addext", "extendedKeyUsage=serverAuth", "-addext", f"subjectAltName={san}")
    shutil.copyfile(ca, console / "ca.pem")
    (console / "operator.token").write_text(secrets.token_hex(32) + "\n")

    # The ledger has no host port. Its bootstrap superuser password never
    # enters the control or console containers. Use a separate login for the app.
    password = secrets.token_hex(32)
    (pg / "postgres.password").write_text(secrets.token_hex(32) + "\n")
    (pg / "01-role.sql").write_text(
        f"CREATE ROLE ledger_app LOGIN PASSWORD '{password}';\nALTER DATABASE pipecraft OWNER TO ledger_app;\n")
    for path in pg.iterdir():
        path.chmod(0o444)  # PostgreSQL entrypoint runs under its own UID.
    for root in (control, console):
        (root / "ledger.dsn").write_text(
            f"host=ledger dbname=pipecraft user=ledger_app password={password} sslmode=disable\n")

    for name, root, pem, identity in [
            ("worker", state, "client.pem", "docker-01"),
            ("ci", Path("/ci"), "ci.pem", "private-ci")]:
        extra = ["--private-registry", "/registry"] if name == "worker" else []
        agent("init", "--root", root, "--agent", identity, "--endpoint", "https://control", *extra)
        public, key = control / (name + ".crt"), Path("/tmp") / (name + ".key")
        certificate(identity, public, key, *leaf, "-addext", "extendedKeyUsage=clientAuth")
        (root / "trust" / pem).write_bytes(public.read_bytes() + key.read_bytes())
        shutil.copyfile(ca, root / "trust/ca.pem")
    for role, root in [("release", "/signer"), ("approval", "/approver")]:
        agent("init", "--root", root)
        agent("keygen", "--private", root + "/private.key", "--public", f"/tmp/{role}.pub")
    for root in (state, Path("/ci"), Path("/signer"), Path("/approver")):
        for role in ("release", "approval"):
            shutil.copyfile(f"/tmp/{role}.pub", root / f"trust/{role}.pub")
    shutil.copyfile(state / "volume.id", control / "worker.volume")


def handoff(source, destination, digest, files):
    # Never forward the signing state, credentials, workspaces, logs or inputs.
    for name in files:
        shutil.copyfile(Path(source) / "registry" / digest / name, Path(destination) / name)
    (Path(destination) / "digest").write_text(digest)


def sign():
    digest = json.loads(agent("pack", "--config", "/signer/agent.json", "--project", "/app/project.flow.json",
                              "--key", "/signer/private.key"))["digest"]
    handoff("/signer", "/signed", digest, ["project.flow.json", "release.json"])


def approve():
    digest = Path("/signed/digest").read_text()
    if not Path("/approved/digest").exists():
        # Automated only for this known synthetic fixture. A real deployment
        # requires an independent reviewer to select and approve the digest.
        agent("approve", "--config", "/approver/agent.json", "--digest", digest,
              "--from", "/signed", "--key", "/approver/private.key", "--ttl-seconds", str(365 * 86400))
        handoff("/approver", "/approved", digest, ["project.flow.json", "release.json", "approval.json"])
    elif Path("/approved/digest").read_text() != digest:
        sys.exit("The design changed. Approve the new digest explicitly.")


def publish():
    digest = Path("/approved/digest").read_text()
    marker = Path("/ci/published")
    if marker.exists():
        if marker.read_text() != digest or not Path("/registry", digest, "approval.json").is_file():
            sys.exit("Unexpected registry state. Reconcile before starting.")
        return
    agent("publish-private", "--config", "/ci/agent.json", "--digest", digest, "--from", "/approved",
          "--registry", "/registry", "--release-id", "orders-v1")
    marker.write_text(digest)


if __name__ == "__main__":
    os.umask(0o077)
    {"provision": provision, "sign": sign, "approve": approve, "publish": publish}[sys.argv[1]]()
