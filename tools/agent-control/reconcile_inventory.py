"""Check a stopped worker's private receipts and emit metadata for a fenced restore.

Run on the worker host only. Requires Python 3.10+ and no third-party packages.
The output intentionally omits private paths, output hashes, profiles and rows.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


def require(condition):
    if not condition:
        raise ValueError("inconsistent private evidence")


def checked(path, *, directory=False):
    info = path.lstat()
    require(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    if directory:
        require(stat.S_ISDIR(info.st_mode))
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return path


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def read(path, limit=65536):
    with checked(path).open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit)
    return json.loads(data, object_pairs_hook=unique)


def verify_hash(path, expected):
    digest = hashlib.sha256()
    with checked(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    require(digest.hexdigest() == expected)


def database_evidence(path):
    if path is None:
        return {}
    rows = read(path, 64 * 1024 * 1024)
    require(isinstance(rows, list))
    records = {row["run_id"]: row for row in rows}
    require(len(records) == len(rows))
    return records


def verify_database(record, evidence):
    job, proof = record["job"], record["database"]
    receipt = evidence.pop(job["run_id"], None)
    if receipt is None:
        require(record["phase"] != "published")
        return False
    require(record["phase"] in ("granted", "published"))
    require(receipt == {
        "run_id": job["run_id"], "output_id": record["file"], "binding": job["binding"],
        "release_sha256": job["digest"], "output_sha256": record["output_sha256"],
        "row_count": record["counts"]["rows"], "installation_id": proof["installation"],
        "snapshot_sha256": proof["snapshot_sha256"], "source_rows": proof["source_rows"],
    })
    return True


def collect(root, authority_id, database_records=None):
    require(re.fullmatch("[a-f0-9]{32}", authority_id))
    root = root.absolute()
    for parent in reversed(root.parents):
        checked(parent, directory=True)
    checked(root, directory=True)
    # Match Store::lock. Read the complete inventory only while holding the
    # agent's exclusive lock, then let close release it, including on errors.
    with checked(root / ".agent.lock").open("r+b") as lock:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        config = read(root / "agent.json")
        require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", config["agent"]))
        volume = checked(root / "volume.id").read_text(encoding="ascii")
        require(re.fullmatch("[a-f0-9]{32}", volume))
        require(config["endpoint"].startswith("https://") and not config["dev_loopback"])
        require(not config["allow_db"] or database_records is not None)
        evidence = database_evidence(database_records)
        journals = checked(root / "journal", directory=True)
        outputs = checked(root / "output", directory=True)
        seals = checked(root / "sealed", directory=True)
        records = {}
        pending = None
        for path in journals.iterdir():
            entry = read(path)
            rid = entry["job"]["run_id"]
            require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", rid))
            if path.name == "pending.json":
                pending = entry
            else:
                require(path.name == rid + ".receipt.json" and entry["phase"] == "published")
                records[rid] = entry
        if pending is not None:
            rid = pending["job"]["run_id"]
            if rid in records:
                # Power loss after receipt fsync and before the pending record
                # was updated to published leaves the preceding granted phase.
                require(pending["phase"] in ("granted", "published"))
                require(dict(pending, phase="published") == records[rid])
            else:
                require(pending["phase"] in ("prepared", "granted"))
                records[rid] = pending

        summary = []
        final = set()
        for rid, record in sorted(records.items()):
            job = record["job"]
            require(record["volume"] == volume and record["agent"] == config["agent"])
            require(record["authority"] == config["endpoint"] and record["scope"] == config["scope"])
            require(job["binding"] == record["scope"]["binding"])
            require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", job["binding"]))
            require(re.fullmatch("[a-f0-9]{64}", job["digest"]))
            require(type(job["attempt"]) is int and 1 <= job["attempt"] <= 100)
            require(job["runtime"] == ("db-v1" if config["allow_db"] else "csv-v1"))
            require(re.fullmatch("[a-f0-9]{32}", record["seal"]))
            if record["file"].startswith("db:"):
                require(config["allow_db"] and database_records is not None)
                delivered = verify_database(record, evidence)
            else:
                require("database" not in record)
                folder = checked(outputs / rid, directory=True)
                files = list(folder.iterdir())
                delivered = bool(files)
                if delivered:
                    require(len(files) == 1 and files[0].name == record["file"])
                    require(record["phase"] != "prepared")
                    verify_hash(files[0], record["output_sha256"])
                    final.add(rid)
            if not delivered:
                require(record["phase"] != "published")
                verify_hash(seals / record["seal"], record["output_sha256"])
            # The ledger only accepts these fixed operational fields.
            item = {key: job[key] for key in ("run_id", "binding", "digest", "runtime", "attempt")}
            summary.append(dict(item, phase=record["phase"]))
        require(not evidence)
        for path in outputs.iterdir():
            if any(checked(path, directory=True).iterdir()):
                require(path.name in final)
        return dict(agent=config["agent"], volume=volume, authority_id=authority_id, records=summary)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--root", required=True, type=Path)
    cli.add_argument("--authority-id", required=True)
    cli.add_argument("--output", required=True, type=Path)
    cli.add_argument("--database-records", type=Path, help="private destination evidence, required for DB workers")
    args = cli.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    try:
        evidence = collect(args.root, args.authority_id, args.database_records)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(evidence, stream, separators=(",", ":"))
        return 0
    except (ValueError, KeyError, OSError, TypeError, AttributeError, RecursionError):
        print('{"error":"inventory_not_verified"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
