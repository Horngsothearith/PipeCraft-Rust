"""Build a self-contained Compose ZIP with the matched Linux binaries and public files only."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[3]
RELEASE = ROOT.parent / "PipeCraft-Agent-Release"
DOCKER = Path("deploy/agent/docker")
CONTROL = Path("tools/agent-control")
OUTPUT = RELEASE / "pipecraft-agent-docker.zip"


def main():
    files = [
        ".gitignore", "compose.yaml", "compose.agent.yaml", "compose.enterprise.yaml",
        "compose.registry.yaml", "worker.env.example",
        "deploy/agent/DATABASE.md", "deploy/agent/postgres-publication.sql",
        "deploy/agent/README.md", DOCKER / "README.md",
        DOCKER / "enterprise_control.py", DOCKER / "enterprise_private.py",
        DOCKER / "Dockerfile.dockerignore", DOCKER / "worker.sh", DOCKER / "worker.yaml",
        DOCKER / "setup.py", CONTROL / "control.py", CONTROL / "control_center.py",
        CONTROL / "log_store.py", CONTROL / "requirements-postgres.txt",
        CONTROL / "postgres_ledger.py", CONTROL / "private_registry.py",
        CONTROL / "README.md", CONTROL / "POSTGRES.md", CONTROL / "PRIVATE_REGISTRY.md",
        CONTROL / "e2e_compose.py", CONTROL / "e2e_postgres_publication.py",
        CONTROL / "ui/app.js", CONTROL / "ui/index.html", CONTROL / "ui/styles.css",
        "crates/pipecraft-agent/fixtures/orders/project.flow.json",
        "crates/pipecraft-agent/fixtures/orders/expected.csv",
    ]
    data = {Path(name).as_posix(): (ROOT / name).read_bytes() for name in files}
    data["README.md"] = (ROOT / DOCKER / "README.md").read_bytes()
    data["THIRD-PARTY-NOTICES.txt"] = (RELEASE / "THIRD-PARTY-NOTICES.txt").read_bytes()
    dockerfile = (ROOT / DOCKER / "Dockerfile").read_bytes()
    if dockerfile.count(b"ARG AGENT_BUILD=source") != 1:
        raise RuntimeError("Missing Dockerfile build selector")
    data[(DOCKER / "Dockerfile").as_posix()] = dockerfile.replace(
        b"ARG AGENT_BUILD=source", b"ARG AGENT_BUILD=prebuilt")
    with tempfile.TemporaryDirectory(prefix="compose-", dir=RELEASE) as tmp:
        subprocess.run(["docker", "build", "--platform", "linux/amd64", "--target", "export",
                        "-f", DOCKER / "Dockerfile", "--output", f"type=local,dest={tmp}", "."],
                       cwd=ROOT, check=True)
        for binary in ("bin/pipecraft-agent", "bin/pipecraft-runner"):
            data[binary] = (Path(tmp) / binary).read_bytes()
        data["SHA256SUMS.txt"] = "".join(
            f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in sorted(data.items())
        ).encode("ascii")
        archive = Path(tmp) / OUTPUT.name
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, content in sorted(data.items()):
                entry = zipfile.ZipInfo(f"{OUTPUT.stem}/{name}")
                entry.create_system = 3
                entry.external_attr = (0o100755 if name.startswith("bin/") or name.endswith(".sh")
                                       else 0o100644) << 16
                bundle.writestr(entry, content, compress_type=zipfile.ZIP_DEFLATED)
        archive.replace(OUTPUT)
    entry = f"{hashlib.sha256(OUTPUT.read_bytes()).hexdigest()}  {OUTPUT.name}"
    manifest = RELEASE / "SHA256SUMS.txt"
    lines = manifest.read_text(encoding="ascii").splitlines() if manifest.exists() else []
    lines = [line for line in lines if not line.endswith("  " + OUTPUT.name)]
    manifest.write_text("\n".join([*lines, entry]) + "\n", encoding="ascii", newline="\n")
    print(entry)


if __name__ == "__main__":
    main()
