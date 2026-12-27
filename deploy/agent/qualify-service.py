"""Read-only verification of an installed service across an operator-controlled restart or reboot."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


DESIGN = "7ef955ea1aefda4fce0a2b625e4137d4dd0a46a1634dccb10e534df0ec574416"
CSV = "652493e57c5d5a4b447a479ff132d733dad5f35e4cb75d7f6740fd5e60becc02"
RUN_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


class QualificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise QualificationError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
                          timeout=15).stdout.decode("utf-8-sig").strip()


def linux_service():
    import pwd
    fields = ("ActiveState", "SubState", "Type", "UnitFileState", "User", "Group",
              "NoNewPrivileges", "MainPID", "InvocationID", "MemoryMax", "TasksMax")
    output = command("systemctl", "show", "pipecraft-agent.service", "--property=" + ",".join(fields))
    info = dict(line.split("=", 1) for line in output.splitlines())
    require(info["ActiveState"] == "active" and info["SubState"] == "running"
            and info["UnitFileState"] == "enabled" and info["Type"] == "notify",
            "Expected an enabled, running systemd notify service.")
    require(info["User"] == info["Group"] == "pipecraft-agent" and info["NoNewPrivileges"] == "yes",
            "Unexpected service account or privileges.")
    require(0 < int(info["MemoryMax"]) <= 2 * 1024 ** 3 and 0 < int(info["TasksMax"]) <= 128,
            "The service exceeds the reference resource limits.")
    pid = int(info["MainPID"])
    require(pid > 1 and re.fullmatch("[a-f0-9]{32}", info["InvocationID"]), "Missing invocation ID.")
    account = pwd.getpwnam("pipecraft-agent")
    proc = Path("/proc") / str(pid)
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
    require(account.pw_uid > 0 and set(status["Uid"].split()) == {str(account.pw_uid)}
            and set(status["Gid"].split()) == {str(account.pw_gid)}
            and int(status["NoNewPrivs"]) == 1 and int(status["CapEff"], 16) == 0,
            "The live service process has unexpected credentials.")
    root = Path("/var/lib/pipecraft-agent")
    exe = "/opt/pipecraft-agent/pipecraft-agent"
    args = (proc / "cmdline").read_bytes().split(b"\0")
    require(os.readlink(proc / "exe") == exe
            and args == [os.fsencode(exe), b"service", b"--config", os.fsencode(root / "agent.json"), b""],
            "Unexpected service binary or configuration.")
    return root, Path("/proc/sys/kernel/random/boot_id").read_text().strip(), info["InvocationID"]


def windows_service():
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$service = Get-CimInstance Win32_Service -Filter "Name='PipeCraftAgent'"
if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or
    $service.StartName -ne 'NT SERVICE\PipeCraftAgent') { throw 'Service identity or state' }
$process = Get-CimInstance Win32_Process -Filter ("ProcessId=" + $service.ProcessId)
$owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
$expected = [Security.Principal.NTAccount]::new($service.StartName).Translate([Security.Principal.SecurityIdentifier])
$exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PipeCraftAgent\pipecraft-agent.exe'
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'PipeCraftAgent'
$line = '"{0}" service --config "{1}\agent.json"' -f $exe,$root
if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $expected.Value -or
    $service.PathName -ne $line -or $process.ExecutablePath -ne $exe -or
    $process.CommandLine -ne $line) { throw 'Unexpected service process' }
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
@{ root = $root; boot = $boot.ToUniversalTime().Ticks
   invocation = $process.CreationDate.ToUniversalTime().Ticks } | ConvertTo-Json -Compress
"""
    info = json.loads(command(str(shell), "-NoProfile", "-NonInteractive", "-Command", script))
    return Path(info["root"]), str(info["boot"]), str(info["invocation"])


def local_service():
    if sys.platform == "linux":
        return linux_service()
    if sys.platform == "win32":
        return windows_service()
    raise QualificationError("Only Linux and Windows are supported.")


def read_private(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 65536
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "Expected a small regular file without links.")
    with path.open("rb") as stream:
        data = stream.read(65537)
    require(0 < len(data) <= 65536, "Empty or oversized evidence.")
    return data


def evidence(root, run_id, phase):
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id), "Invalid run ID.")
    config = read_private(root / "agent.json")
    cfg = json.loads(config)
    volume = read_private(root / "volume.id").decode("ascii")
    require(re.fullmatch("[a-f0-9]{32}", volume) and not cfg["dev_loopback"] and not cfg["allow_db"]
            and (cfg.get("private_registry") or cfg.get("private_registry_url")),
            "Expected a private CSV worker.")
    pending = root / "journal/pending.json"
    receipt = root / "journal" / (run_id + ".receipt.json")
    output = root / "output" / run_id / "paid-orders.csv"
    published = phase == "published"
    state = read_private(receipt if published else pending)
    record = json.loads(state)
    job = record["job"]
    require(record["agent"] == cfg["agent"] and record["volume"] == volume
            and record["authority"] == cfg["endpoint"] and record["scope"] == cfg["scope"]
            and job["binding"] == cfg["scope"]["binding"] and job["runtime"] == "csv-v1"
            and job["run_id"] == run_id and job["digest"] == DESIGN and record["phase"] == phase
            and record["file"] == "paid-orders.csv" and record["output_sha256"] == CSV
            and record["counts"] == {"rows": 9, "rejected": 3},
            "Journal does not match the approved synthetic run, service identity or requested phase.")
    result = {"config": sha(config), "volume": sha(volume.encode()), "run_id": run_id,
              "attempt": job["attempt"], "phase": phase}
    if published:
        require(not pending.exists() and list(output.parent.iterdir()) == [output]
                and sha(read_private(output)) == CSV, "Publication is incomplete, duplicated or changed.")
        info = output.stat()
        result.update(receipt=sha(state), inode=info.st_ino, modified=info.st_mtime_ns)
    else:
        seal = record["seal"]
        require(isinstance(seal, str) and re.fullmatch("[a-f0-9]{32}", seal)
                and sha(read_private(root / "sealed" / seal)) == CSV
                and not receipt.exists() and not output.exists(),
                "Expected a sealed, unpublished result.")
    return result


def capture(run_id, phase):
    root, boot, invocation = local_service()
    result = evidence(root, run_id, phase)
    require((root, boot, invocation) == local_service(), "Service changed during the check.")
    return dict(result, boot=boot, invocation=invocation, platform=sys.platform)


def verify(before, after, transition):
    require(before["platform"] == after["platform"] and before["invocation"] != after["invocation"],
            "Expected a new invocation of the same native service.")
    require((before["boot"] != after["boot"]) == (transition == "reboot"),
            "Boot identity does not match the requested restart or reboot.")
    for key in ("config", "volume", "run_id", "attempt"):
        require(before[key] == after[key], "Configuration, volume or run assignment changed.")
    require(after["phase"] == "published", "The result has not been published.")
    if before["phase"] == "published":
        for key in ("receipt", "inode", "modified"):
            require(before[key] == after[key], "Published evidence was rewritten.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="operation", required=True)
    record = sub.add_parser("capture")
    record.add_argument("--run-id", required=True)
    record.add_argument("--phase", choices=["prepared", "granted", "published"], default="published")
    record.add_argument("--report", required=True, type=Path)
    check = sub.add_parser("verify")
    check.add_argument("--after", required=True, choices=["restart", "reboot"])
    check.add_argument("--report", required=True, type=Path)
    args = cli.parse_args()
    if args.operation == "capture":
        baseline = capture(args.run_id, args.phase)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(baseline, stream, sort_keys=True)
        print("Captured native service evidence. The service and host are unchanged.")
    else:
        baseline = json.loads(read_private(args.report))
        verify(baseline, capture(baseline["run_id"], "published"), args.after)
        print("Verified service identity, restart boundary, pinned volume and one matching CSV receipt.")


if __name__ == "__main__":
    try:
        main()
    except QualificationError as exc:
        sys.exit(str(exc))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        sys.exit("Unable to read verified service evidence. Check permissions, service state and the report path.")
