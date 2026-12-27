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
MAX_OUTPUT = 64 * 1024 * 1024
RUN_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
HEX32 = re.compile(r"[a-f0-9]{32}")
HEX64 = re.compile(r"[a-f0-9]{64}")


class QualificationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise QualificationError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON keys are not permitted.")
    return obj


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
                          timeout=15).stdout.decode("utf-8-sig").strip()


def linux_service():
    import pwd
    fields = ("ActiveState", "SubState", "Type", "UnitFileState", "User", "Group",
              "NoNewPrivileges", "MainPID", "InvocationID", "MemoryMax", "MemorySwapMax",
              "TasksMax", "ProtectSystem", "RestrictNamespaces")
    output = command("systemctl", "show", "pipecraft-agent.service", "--property=" + ",".join(fields))
    info = dict(line.split("=", 1) for line in output.splitlines())
    require(info["ActiveState"] == "active" and info["SubState"] == "running"
            and info["UnitFileState"] == "enabled" and info["Type"] == "notify",
            "Expected an enabled, running systemd notify service.")
    require(info["User"] == info["Group"] == "pipecraft-agent" and info["NoNewPrivileges"] == "yes",
            "Unexpected service account or privileges.")
    require(0 < int(info["MemoryMax"]) <= 2 * 1024 ** 3 and 0 < int(info["TasksMax"]) <= 128,
            "The service exceeds the reference resource limits.")
    require(info["MemorySwapMax"] == "0" and info["ProtectSystem"] == "strict"
            and info["RestrictNamespaces"] == "yes",
            "The service is missing required hardening controls.")
    pid = int(info["MainPID"])
    require(pid > 1 and HEX32.fullmatch(info["InvocationID"]), "Missing invocation ID.")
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
$privs = (& sc.exe qprivs PipeCraftAgent | Out-String)
if ($LASTEXITCODE -ne 0 -or $privs -notmatch '(?m)\bSeChangeNotifyPrivilege\b') { throw 'Service privileges' }
$envValues = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\PipeCraftAgent' -Name Environment).Environment
if (@($envValues) -notcontains 'PIPECRAFT_PRODUCTION=1') { throw 'Service environment' }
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


def check_regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "Expected a regular file without links.")
    return info


def read_private(path, limit=65536):
    info = check_regular(path)
    require(info.st_size <= limit, "Empty or oversized evidence.")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "Empty or oversized evidence.")
    return data


def hash_private(path, limit=MAX_OUTPUT):
    info = check_regular(path)
    require(info.st_size <= limit, "Oversized output evidence.")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            require(total <= limit, "Oversized output evidence.")
            digest.update(chunk)
    return digest.hexdigest()


def verify_counts(counts):
    require(isinstance(counts, dict) and set(counts) == {"rows", "rejected"}
            and type(counts["rows"]) is int and counts["rows"] >= 0
            and type(counts["rejected"]) is int and counts["rejected"] >= 0,
            "Invalid row counts in journal.")


def safe_csv_name(name):
    return (isinstance(name, str) and name.endswith(".csv")
            and not name.startswith(".") and "~" not in name
            and "/" not in name and "\\" not in name and ".." not in name)


def load_database_records(path):
    rows = json.loads(read_private(Path(path), limit=MAX_OUTPUT), object_pairs_hook=unique_object)
    require(isinstance(rows, list), "Database records must be a JSON array.")
    records = {}
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("run_id"), str),
                "Each database record must be an object with a run_id.")
        rid = row["run_id"]
        require(rid not in records, "Duplicate run_id in database records.")
        records[rid] = row
    return records


def verify_database_record(record, phase, database_records):
    job = record["job"]
    proof = record.get("database")
    require(isinstance(proof, dict)
            and isinstance(proof.get("installation"), str) and bool(proof["installation"])
            and isinstance(proof.get("snapshot_sha256"), str) and HEX64.fullmatch(proof["snapshot_sha256"])
            and type(proof.get("source_rows")) is int and proof["source_rows"] >= 0,
            "Journal is missing valid database proof metadata.")
    if database_records is None:
        return proof
    records = load_database_records(database_records)
    receipt = records.get(job["run_id"])
    if receipt is None:
        require(phase != "published", "Published DB run is missing its destination receipt.")
        return proof
    require(phase in ("granted", "published"), "Unexpected database receipt before commit grant.")
    expected = {
        "run_id": job["run_id"],
        "output_id": record["file"],
        "binding": job["binding"],
        "release_sha256": job["digest"],
        "output_sha256": record["output_sha256"],
        "row_count": record["counts"]["rows"],
        "installation_id": proof["installation"],
        "snapshot_sha256": proof["snapshot_sha256"],
        "source_rows": proof["source_rows"],
    }
    require(receipt == expected, "Database destination receipt does not match journal evidence.")
    return proof


def evidence(root, run_id, phase, *, mode="csv", digest=None, output_file=None, database_records=None):
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id), "Invalid run ID.")
    require(mode in ("csv", "db"), "Unsupported qualification mode.")
    if mode == "csv":
        require(database_records is None, "--database-records is only valid in db mode.")
    if digest is not None:
        require(isinstance(digest, str) and HEX64.fullmatch(digest), "Invalid expected digest.")
    config = read_private(root / "agent.json")
    cfg = json.loads(config, object_pairs_hook=unique_object)
    volume = read_private(root / "volume.id").decode("ascii")
    require(HEX32.fullmatch(volume) and not cfg["dev_loopback"]
            and (cfg.get("private_registry") or cfg.get("private_registry_url")),
            "Expected a private native worker.")
    pending = root / "journal/pending.json"
    receipt = root / "journal" / (run_id + ".receipt.json")
    published = phase == "published"
    state = read_private(receipt if published else pending)
    record = json.loads(state, object_pairs_hook=unique_object)
    job = record["job"]
    seal = record["seal"]
    require(isinstance(seal, str) and HEX32.fullmatch(seal), "Invalid seal identifier.")
    require(record["agent"] == cfg["agent"] and record["volume"] == volume
            and record["authority"] == cfg["endpoint"] and record["scope"] == cfg["scope"]
            and job["binding"] == cfg["scope"]["binding"]
            and job["run_id"] == run_id and record["phase"] == phase,
            "Journal does not match the service identity, run ID or requested phase.")

    if mode == "db":
        require(cfg["allow_db"] is True and job["runtime"] == "db-v1",
                "Expected a private DB worker and db-v1 run.")
        expected_digest = digest if digest is not None else job["digest"]
        require(isinstance(expected_digest, str) and HEX64.fullmatch(expected_digest)
                and job["digest"] == expected_digest,
                "Journal digest does not match expected DB release.")
        require(isinstance(record["file"], str) and record["file"].startswith("db:"),
                "Expected a db: output target in journal.")
        if output_file is not None:
            require(record["file"] == output_file, "Database output target does not match --output-file.")
        require(isinstance(record["output_sha256"], str) and HEX64.fullmatch(record["output_sha256"]),
                "Invalid output hash in journal.")
        verify_counts(record["counts"])
        proof = verify_database_record(record, phase, database_records)
        result = {
            "config": sha(config), "volume": sha(volume.encode()), "run_id": run_id,
            "attempt": job["attempt"], "phase": phase, "mode": "db",
            "digest": job["digest"], "output_file": record["file"],
            "output_sha256": record["output_sha256"],
            "database_installation": proof["installation"],
            "snapshot_sha256": proof["snapshot_sha256"],
            "source_rows": proof["source_rows"],
        }
        if published:
            require(not pending.exists(), "Pending journal still exists after DB publication.")
            result.update(receipt=sha(state))
        else:
            require(hash_private(root / "sealed" / seal) == record["output_sha256"]
                    and not receipt.exists(),
                    "Expected a sealed, unpublished DB result.")
        return result

    require(not cfg["allow_db"] and job["runtime"] == "csv-v1",
            "Expected a private CSV worker.")
    require("database" not in record, "Unexpected database proof on CSV run.")
    if digest is None:
        require(output_file in (None, "paid-orders.csv"),
                "Custom --output-file requires --digest in csv mode.")
        require(job["digest"] == DESIGN and record["file"] == "paid-orders.csv"
                and record["output_sha256"] == CSV
                and record["counts"] == {"rows": 9, "rejected": 3},
                "Journal does not match the approved synthetic run, service identity or requested phase.")
        expected_hash = CSV
    else:
        require(job["digest"] == digest, "Journal digest does not match --digest.")
        require(safe_csv_name(record["file"]), "Invalid CSV output filename in journal.")
        if output_file is not None:
            require(record["file"] == output_file, "CSV output filename does not match --output-file.")
        require(isinstance(record["output_sha256"], str) and HEX64.fullmatch(record["output_sha256"]),
                "Invalid output hash in journal.")
        verify_counts(record["counts"])
        expected_hash = record["output_sha256"]

    output = root / "output" / run_id / record["file"]
    result = {
        "config": sha(config), "volume": sha(volume.encode()), "run_id": run_id,
        "attempt": job["attempt"], "phase": phase, "mode": "csv",
        "digest": job["digest"], "output_file": record["file"],
        "output_sha256": expected_hash,
    }
    if published:
        require(not pending.exists() and list(output.parent.iterdir()) == [output]
                and hash_private(output) == expected_hash,
                "Publication is incomplete, duplicated or changed.")
        info = output.stat()
        result.update(receipt=sha(state), inode=info.st_ino, modified=info.st_mtime_ns)
    else:
        require(hash_private(root / "sealed" / seal) == expected_hash
                and not receipt.exists() and not output.exists(),
                "Expected a sealed, unpublished result.")
    return result


def capture(run_id, phase, *, mode="csv", digest=None, output_file=None, database_records=None):
    root, boot, invocation = local_service()
    result = evidence(root, run_id, phase, mode=mode, digest=digest,
                      output_file=output_file, database_records=database_records)
    require((root, boot, invocation) == local_service(), "Service changed during the check.")
    return dict(result, boot=boot, invocation=invocation, platform=sys.platform)


def verify(before, after, transition):
    require(before["platform"] == after["platform"] and before["invocation"] != after["invocation"],
            "Expected a new invocation of the same native service.")
    require((before["boot"] != after["boot"]) == (transition == "reboot"),
            "Boot identity does not match the requested restart or reboot.")
    for key in ("config", "volume", "run_id", "attempt"):
        require(before[key] == after[key], "Configuration, volume or run assignment changed.")
    for key in ("mode", "digest", "output_file", "output_sha256",
                "database_installation", "snapshot_sha256", "source_rows"):
        if key in before:
            require(before[key] == after.get(key), "Run mode, release or output evidence changed.")
    require(after["phase"] == "published", "The result has not been published.")
    if before["phase"] == "published":
        keys = ("receipt",) if before.get("mode") == "db" else ("receipt", "inode", "modified")
        for key in keys:
            require(before[key] == after[key], "Published evidence was rewritten.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="operation", required=True)
    record = sub.add_parser("capture")
    record.add_argument("--run-id", required=True)
    record.add_argument("--phase", choices=["prepared", "granted", "published"], default="published")
    record.add_argument("--mode", choices=["csv", "db"], default="csv")
    record.add_argument("--digest")
    record.add_argument("--output-file")
    record.add_argument("--database-records", type=Path)
    record.add_argument("--report", required=True, type=Path)
    check = sub.add_parser("verify")
    check.add_argument("--after", required=True, choices=["restart", "reboot"])
    check.add_argument("--database-records", type=Path)
    check.add_argument("--report", required=True, type=Path)
    args = cli.parse_args()
    if args.operation == "capture":
        baseline = capture(args.run_id, args.phase, mode=args.mode, digest=args.digest,
                           output_file=args.output_file, database_records=args.database_records)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(baseline, stream, sort_keys=True)
        print("Captured native service evidence. The service and host are unchanged.")
    else:
        baseline = json.loads(read_private(args.report), object_pairs_hook=unique_object)
        mode = baseline.get("mode", "csv")
        verify(baseline, capture(baseline["run_id"], "published", mode=mode,
                                 digest=baseline.get("digest"),
                                 output_file=baseline.get("output_file"),
                                 database_records=args.database_records), args.after)
        label = "DB" if mode == "db" else "CSV"
        print(f"Verified service identity, restart boundary, pinned volume and one matching {label} receipt.")


if __name__ == "__main__":
    try:
        main()
    except QualificationError as exc:
        sys.exit(str(exc))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        sys.exit("Unable to read verified service evidence. Check permissions, service state and the report path.")
