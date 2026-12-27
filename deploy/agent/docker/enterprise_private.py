"""Offline bootstrap and isolated private release roles for the synthetic Compose example."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

REGISTRY = "https://registry:9444"
# Only this unmodified synthetic fixture is eligible for unattended approval.
SAMPLE = "7ef955ea1aefda4fce0a2b625e4137d4dd0a46a1634dccb10e534df0ec574416"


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
    tls = Path("/tls")
    roots = [control, console, state, pg, Path("/signer"), Path("/approver"), Path("/ci"), tls, Path("/registry")]
    if any(any(root.iterdir()) for root in roots):
        required = [control / "worker.volume", state / "volume.id", control / "ledger.dsn",
                    console / "ledger.dsn", console / "operator.token", pg / "postgres.password",
                    Path("/ci/trust/ci.pem"), Path("/signer/private.key"), Path("/approver/private.key"),
                    Path("/approver/trust/approver.pem"), tls / "server.key", Path("/registry/registry.db")]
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
                            (tls, "registry", "DNS:registry"),
                            (console, "console", "DNS:console,DNS:localhost,IP:127.0.0.1")]:
        certificate(host, root / "server.pem", root / "server.key", *leaf,
                    "-addext", "extendedKeyUsage=serverAuth", "-addext", f"subjectAltName={san}")
    shutil.copyfile(ca, console / "ca.pem")
    shutil.copyfile(ca, tls / "ca.pem")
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

    for name, root, pem, identity, role in [
            ("worker", state, "client.pem", "docker-01", "agent"),
            ("ci", Path("/ci"), "ci.pem", "private-ci", "ci"),
            ("approver", Path("/approver"), "approver.pem", "reviewer", "approver")]:
        extra = [] if role == "approver" else ["--endpoint", "https://control"]
        agent("init", "--root", root, "--agent", identity, "--private-registry-url", REGISTRY, *extra)
        public = (Path("/tmp") if role == "approver" else control) / (name + ".crt")
        key = Path("/tmp") / (name + ".key")
        certificate(identity, public, key, *leaf, "-addext", "extendedKeyUsage=clientAuth")
        (root / "trust" / pem).write_bytes(public.read_bytes() + key.read_bytes())
        shutil.copyfile(ca, root / "trust/ca.pem")
        subprocess.check_output([sys.executable, "-B", "private_registry.py", "--root", "/registry",
                                 "allow-" + role, "--name", identity, "--client-cert", public])
    agent("init", "--root", "/signer")
    for role, root in [("release", "/signer"), ("approval", "/approver")]:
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
    if Path("/signed/digest").is_file():
        if Path("/signed/digest").read_text() != SAMPLE:
            sys.exit("Unexpected signing state.")
        return
    digest = json.loads(agent("pack", "--config", "/signer/agent.json", "--project", "/app/project.flow.json",
                              "--key", "/signer/private.key"))["digest"]
    if digest != SAMPLE:
        sys.exit("Unexpected design. Only the synthetic sample can be enrolled automatically.")
    handoff("/signer", "/signed", digest, ["project.flow.json", "release.json"])


def publish():
    if Path("/signed/digest").read_text() != SAMPLE:
        sys.exit("Unexpected release.")
    if not Path("/ci/published").is_file():
        agent("publish-private", "--config", "/ci/agent.json", "--digest", SAMPLE,
              "--from", "/signed", "--registry-url", REGISTRY)
        Path("/ci/published").write_text(SAMPLE)


def approve():
    if not Path("/approved/digest").exists():
        agent("approve", "--config", "/approver/agent.json", "--digest", SAMPLE,
              "--registry-url", REGISTRY, "--key", "/approver/private.key", "--ttl-seconds", str(365 * 86400))
        handoff("/approver", "/approved", SAMPLE, ["approval.json"])
    elif Path("/approved/digest").read_text() != SAMPLE:
        sys.exit("Unexpected approval state.")


def register():
    marker = Path("/ci/registered")
    if marker.exists():
        if marker.read_text() != SAMPLE:
            sys.exit("Unexpected registration state.")
        return
    agent("register-private", "--config", "/ci/agent.json", "--digest", SAMPLE,
          "--from", "/signed", "--approval-dir", "/approved", "--release-id", "orders-v1")
    marker.write_text(SAMPLE)


if __name__ == "__main__":
    os.umask(0o077)
    {"provision": provision, "sign": sign, "approve": approve, "publish": publish,
     "register": register}[sys.argv[1]]()
