"""Build a self-contained Compose ZIP with the matched Linux binaries and public files only."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[3]
RELEASE = ROOT.parent / "PipeCraft-Agent-Release"
DOCKER = Path("deploy/agent/docker")
CONTROL = Path("tools/agent-control")
OUTPUT_NAME = "pipecraft-agent-docker.zip"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output-dir", type=Path, default=RELEASE,
                     help="Directory to write pipecraft-agent-docker.zip and SHA256SUMS.txt")
    cli.add_argument("--notices", type=Path, default=RELEASE / "THIRD-PARTY-NOTICES.txt",
                     help="Path to THIRD-PARTY-NOTICES.txt")
    args = cli.parse_args()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / OUTPUT_NAME
    notices = args.notices.resolve()

    files = [
        ".gitignore", "compose.yaml", "compose.agent.yaml", "compose.enterprise.yaml",
        "compose.production.yaml", "compose.registry.yaml", "worker.env.example",
        "SYSTEM-MAP-REVIEW.md",
        "deploy/agent/DATABASE.md", "deploy/agent/postgres-publication.sql",
        "deploy/agent/README.md", "deploy/agent/install-linux.sh",
        "deploy/agent/install-windows.ps1", "deploy/agent/pipecraft-agent.service",
        "deploy/agent/qualify-service.py",
        "deploy/agent/postgres-ha/postgresql-ha.conf",
        "deploy/agent/postgres-ha/pg_hba-ha.conf",
        "deploy/agent/postgres-ha/RUNBOOK.md",
        DOCKER / "README.md", DOCKER / "haproxy.cfg", DOCKER / "production_health.py",
        DOCKER / "registry_health.py",
        DOCKER / "enterprise_control.py", DOCKER / "enterprise_private.py",
        DOCKER / "Dockerfile.dockerignore", DOCKER / "worker.sh", DOCKER / "worker.yaml",
        DOCKER / "setup.py", CONTROL / "control.py", CONTROL / "control_center.py",
        CONTROL / "log_store.py", CONTROL / "update_check.py", CONTROL / "requirements-postgres.txt",
        CONTROL / "postgres_ledger.py", CONTROL / "private_registry.py",
        CONTROL / "reconcile_inventory.py", CONTROL / "audit_legacy.py",
        CONTROL / "cutover_check.py", CONTROL / "backup_restore.py",
        CONTROL / "README.md", CONTROL / "POSTGRES.md", CONTROL / "PRIVATE_REGISTRY.md",
        CONTROL / "e2e_compose.py", CONTROL / "e2e_postgres_publication.py",
        CONTROL / "e2e_production.py",
        CONTROL / "ui/app.js", CONTROL / "ui/index.html", CONTROL / "ui/styles.css",
        "crates/pipecraft-agent/fixtures/orders/project.flow.json",
        "crates/pipecraft-agent/fixtures/orders/expected.csv",
    ]
    data = {Path(name).as_posix(): (ROOT / name).read_bytes() for name in files}
    data["README.md"] = (ROOT / DOCKER / "README.md").read_bytes()
    data["THIRD-PARTY-NOTICES.txt"] = notices.read_bytes()
    dockerfile = (ROOT / DOCKER / "Dockerfile").read_bytes()
    if dockerfile.count(b"ARG AGENT_BUILD=source") != 1:
        raise RuntimeError("Missing Dockerfile build selector")
    data[(DOCKER / "Dockerfile").as_posix()] = dockerfile.replace(
        b"ARG AGENT_BUILD=source", b"ARG AGENT_BUILD=prebuilt")
    with tempfile.TemporaryDirectory(prefix="compose-", dir=output_dir) as tmp:
        subprocess.run(["docker", "build", "--platform", "linux/amd64", "--target", "export",
                        "-f", DOCKER / "Dockerfile", "--output", f"type=local,dest={tmp}", "."],
                       cwd=ROOT, check=True)
        for binary in ("bin/pipecraft-agent", "bin/pipecraft-runner"):
            data[binary] = (Path(tmp) / binary).read_bytes()
        data["SHA256SUMS.txt"] = "".join(
            f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in sorted(data.items())
        ).encode("ascii")
        archive = Path(tmp) / OUTPUT_NAME
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, content in sorted(data.items()):
                entry = zipfile.ZipInfo(f"{output.stem}/{name}")
                entry.create_system = 3
                entry.external_attr = (0o100755 if name.startswith("bin/") or name.endswith(".sh")
                                       else 0o100644) << 16
                bundle.writestr(entry, content, compress_type=zipfile.ZIP_DEFLATED)
        archive.replace(output)
    entry = f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {OUTPUT_NAME}"
    manifest = output_dir / "SHA256SUMS.txt"
    lines = manifest.read_text(encoding="ascii").splitlines() if manifest.exists() else []
    lines = [line for line in lines if not line.endswith("  " + OUTPUT_NAME)]
    manifest.write_text("\n".join([*lines, entry]) + "\n", encoding="ascii", newline="\n")
    print(entry)


if __name__ == "__main__":
    main()
