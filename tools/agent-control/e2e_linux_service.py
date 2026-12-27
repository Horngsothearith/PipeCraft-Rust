"""Run Linux service checks in a disposable container with loopback only."""

from contextlib import ExitStack
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SUITE = "tools/agent-control"
AGENT = "deploy/agent"
FILES = [
    *(f"{SUITE}/{name}.py" for name in ("test_agent", "test_control", "control", "log_store", "test_native_service")),
    *(f"{AGENT}/{name}" for name in ("install-linux.sh", "pipecraft-agent.service", "qualify-service.py")),
    "crates/pipecraft-agent/fixtures/orders/project.flow.json",
    "crates/pipecraft-agent/fixtures/orders/expected.csv",
]


def main():
    tag = "pc-native-service-" + secrets.token_hex(6)
    with ExitStack() as cleanup:
        base = tag + "-worker"
        subprocess.run(["docker", "build", "--platform", "linux/amd64", "--target", "agent",
                        "-t", base, "-f", "deploy/agent/docker/Dockerfile", "."],
                       cwd=ROOT, check=True, timeout=1200)
        cleanup.callback(subprocess.run, ["docker", "image", "rm", base], timeout=60)
        context = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix=tag)))
        for name in FILES:
            target = context / "src" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        (context / "Dockerfile").write_text(f"""
FROM {base}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssl systemd && \\
    useradd --system --user-group --home-dir /state --no-create-home --shell /usr/sbin/nologin pipecraft-agent && \\
    install -d -m 0755 /opt/pipecraft-agent && \\
    install -m 0555 /usr/local/bin/pipecraft-agent /usr/local/bin/pipecraft-runner /opt/pipecraft-agent/
COPY src/ /src/
RUN chmod 0644 /src/{AGENT}/pipecraft-agent.service
USER pipecraft-agent
WORKDIR /src
ENV PIPECRAFT_AGENT=/opt/pipecraft-agent/pipecraft-agent PIPECRAFT_TEST_LINUX_SERVICE=1
""", encoding="ascii", newline="\n")
        subprocess.run(["docker", "build", "--platform", "linux/amd64", "-t", tag, "."],
                       cwd=context, check=True, timeout=600)
        cleanup.callback(subprocess.run, ["docker", "image", "rm", tag], timeout=60)
        # No host mounts, service manager, host networking or privileged mode.
        cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "128",
               "--memory", "2g", "--cpus", "2", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777",
               "--sysctl", "net.ipv4.ip_unprivileged_port_start=443", tag]
        subprocess.run([*cmd, "systemd-analyze", "verify", f"/src/{AGENT}/pipecraft-agent.service"],
                       check=True, timeout=60)
        subprocess.run([*cmd, "sh", f"{AGENT}/install-linux.sh", "--check", "--allow-db",
                        "--private-registry-url", "https://registry.internal:9444", "/opt/pipecraft-agent",
                        "linux01", "https://control.internal", "acme", "prod", "database", "v1"],
                       check=True, timeout=60)
        subprocess.run([*cmd, "sh", f"{AGENT}/install-linux.sh", "--check", "--upgrade",
                        "/opt/pipecraft-agent"], check=True, timeout=60)
        subprocess.run([*cmd, "python3", "-B", f"{SUITE}/test_native_service.py", "-v"],
                       check=True, timeout=180)


if __name__ == "__main__":
    main()
