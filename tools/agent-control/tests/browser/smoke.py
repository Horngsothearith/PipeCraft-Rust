"""Run the browser QA suite on temporary loopback instances of the real app."""

import argparse
import contextlib
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import control
import control_center as cc


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def seed(service, now, stress=False):
    fleet = [
        ("batch", "prod", "weighted", ["linux-01", "linux-02", "win-03", "win-04"]),
        ("analytics", "prod", "least_loaded", ["etl-01", "etl-02", "etl-03"]),
        ("reporting", "stage", "round_robin", ["win-01", "win-02", "win-05"]),
    ]
    catalog = [
        ("orders-sync", "Order reconciliation", "Match paid orders to settlement records.", 0, "any", 900),
        (
            "warehouse",
            "Warehouse ingest",
            "Load source tables into the analytics warehouse.",
            1,
            "linux",
            3600,
        ),
        ("daily-ledger", "Daily ledger", "Generate the finance ledger for review.", 2, "windows", 86400),
        (
            "partner-export",
            "Partner exports",
            "Publish daily merchant settlement reports.",
            0,
            "windows",
            86400,
        ),
        ("inventory", "Inventory updates", "Refresh the inventory snapshot.", 1, "linux", 1800),
        (
            "weekly-sales",
            "Weekly sales report",
            "Consolidate weekly store-level sales by region.",
            2,
            "windows",
            604800,
        ),
        ("invoice-archive", "Invoice archive", "Archive signed invoices for accounting.", 0, "linux", 7200),
    ]
    if stress:
        fleet[1] = (
            "analytics-" + "z" * 54,
            "preprod-" + "a" * 56,
            "weighted",
            ["etl-01", "etl-02", "a" * 64],
        )
        catalog[1] = ("z" * 64, "A" * 120, "X" * 400, 1, "linux", 60)
    specs = []
    with service.ledger.transaction() as (db, _):
        for i, (pool, env, strategy, agents) in enumerate(fleet):
            db.execute("INSERT INTO pools VALUES(?,?,?,?,?,?)", ("northwind", env, pool, strategy, 5, 30))
            for j, name in enumerate(agents):
                os_name = "windows" if name.startswith("win") else "linux"
                cores = 8 if name.startswith("win") else 4
                cpu_x10 = (185, 742, 924, 410)[j % 4]
                ram_total = 16384 if cores == 8 else 8192
                ram_used = int(ram_total * (0.34, 0.72, 0.91, 0.52)[j % 4])
                load_x100 = None if os_name == "windows" else (48, 295, 420, 118)[j % 4]
                seen_at = now - (430 if name in {"win-02", "win-05"} else j + 1)
                db.execute(
                    """INSERT INTO agents(agent,tenant,environment,pool,auth,fingerprint,enabled,volume,os,arch,
                    runtime,binding,weight,draining,last_seen,cpu_pct_x10,ram_used_mb,ram_total_mb,load_1m_x100,cpu_cores,metrics_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        name,
                        "northwind",
                        env,
                        pool,
                        "cert",
                        digest(name),
                        int(name != "win-05"),
                        digest(name)[:32],
                        os_name,
                        "x86_64",
                        "csv-v1",
                        "v1",
                        (3, 2, 1, 1)[j] if i == 0 else 1,
                        int(name == "win-04"),
                        seen_at,
                        cpu_x10,
                        ram_used,
                        ram_total,
                        load_x100,
                        cores,
                        seen_at,
                    ),
                )
    for i, (job, title, description, index, os_name, interval) in enumerate(catalog):
        pool, env, _, agents = fleet[index]
        spec = {
            "tenant": "northwind",
            "environment": env,
            "pool": pool,
            "digest": digest(job),
            "binding": "v1",
            "os": os_name,
        }
        service.register_job(dict(job_id=job, name=title, description=description, **spec))
        schedule = job[:54] + "-timer"
        service.create_schedule(
            dict(schedule_id=schedule, due=now + interval - 35, every_seconds=interval, **spec)
        )
        if i == 5:
            service.set_schedule_enabled(schedule, False)
        specs.append(
            (
                job,
                spec,
                schedule,
                [a for a in agents if os_name == "any" or a.startswith("win") == (os_name == "windows")],
            )
        )
    recent = [
        (0, "running", "linux-01"),
        (1, "done", "etl-01"),
        (3, "queued", None),
        (2, "failed", "win-01"),
        (4, "committing", "etl-02"),
        (6, "running", "linux-02"),
        (1, "queued", None),
        (5, "cancelled", None),
        (0, "done", "linux-01"),
        (3, "done", "win-03"),
        (2, "queued", None),
        (4, "running", "etl-03" if not stress else "a" * 64),
    ]
    with service.ledger.transaction() as (db, _):
        db.execute("UPDATE events SET at=?", (now - 192 * 120,))
        for n in reversed(range(184)):
            if n < len(recent):
                i, state, agent = recent[n]
            else:
                i = n % len(specs)
                state = "failed" if not n % 53 else "cancelled" if not n % 73 else "done"
                agents = specs[i][-1]
                agent = agents[(n // len(specs)) % len(agents)] if state != "cancelled" else None
            job, spec, schedule, _ = specs[i]
            run_id = (job[:58] + "-" + str(28463 - n)) if not stress or n else "x" * 64
            due = now - 8 - (n * 7 if n < 12 else n * 120)
            control.enqueue(db, due, run_id, spec, due, schedule if n % 5 == 1 else None)
            if state == "queued":
                continue
            db.execute(
                "UPDATE runs SET state=?, owner=?, volume=?, attempt=?, expires=?, code=? WHERE run_id=?",
                (
                    state,
                    agent,
                    digest(agent)[:32] if agent else None,
                    1 if agent else 0,
                    now + 43 if state == "running" else None,
                    "invalid_input" if state == "failed" else None,
                    run_id,
                ),
            )
            run = control.get_run(db, run_id)
            if agent:
                db.execute("UPDATE agents SET dispatched_count=dispatched_count+1 WHERE agent=?", (agent,))
                control.event(db, due + 1, "claimed", run=run)
            if state in {"done", "committing"}:
                control.event(db, due + 3, "committing", run=run)
            if state in {"done", "failed", "cancelled"}:
                control.event(db, due + 5, state, run=run)
    if stress:
        for i in range(9):
            service.ledger.allow(
                f"runner-{i}", ("northwind", "qa", f"qa-{i}"), "token", secrets.token_hex(24).encode()
            )
    assert service.overview()["summary"]["runs_total"] == 184


@contextlib.contextmanager
def instance(mode):
    with tempfile.TemporaryDirectory(prefix="qa-", dir=HERE) as temp:
        db = Path(temp) / "fixture.db"
        cc.ensure_db_initialized(db)
        now = int(time.time())
        ledger = control.Ledger(db, lease=60, attempts=3, clock=lambda: now)
        service = cc.ControlCenterService(ledger, allow_dev_tokens=True)
        if mode == "demo":
            cc.seed_demo_data(ledger, secrets.token_hex(24).encode())
        elif mode != "empty":
            seed(service, now, mode == "stress")
        token = secrets.token_hex(24)
        sessions = cc.SessionStore(digest(token))
        with cc.ControlCenterServer(("127.0.0.1", 0), service, sessions, tls=None) as server:
            worker = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            worker.start()
            try:
                yield {"url": f"http://127.0.0.1:{server.server_address[1]}", "token": token, "mode": mode}
            finally:
                server.shutdown()
                worker.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="Only sign in and capture overview and login")
    parser.add_argument(
        "--demo", action="store_true", help="Capture sign-in and overview with freshly seeded demo data"
    )
    parser.add_argument("--stress", action="store_true", help="Use unusually long IDs and descriptions")
    parser.add_argument("--out", default="shots", help="Output folder name within tests/browser/reports/")
    parser.add_argument("--widths", default="1440,390", help="Comma-separated CSS pixel widths")
    parser.add_argument("--populated", action="store_true", help="Skip empty state")
    parser.add_argument("--ui", type=Path, help="Override static asset directory")
    parser.add_argument("--strict", action="store_true", help="Fail on page or accessibility warnings")
    parser.add_argument("--mutate", action="store_true", help="Test submissions against disposable data")
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Also test agent lifecycle and destructive confirmations on local fixtures",
    )
    parser.add_argument("--axe", action="store_true", help="Full accessibility scan, if axe-core installed")

    args = parser.parse_args()
    if args.demo and (args.stress or args.mutate or args.deep):
        parser.error("--demo only captures the bundled demo fixture")
    if args.quick and (args.mutate or args.deep):
        parser.error("--quick only captures sign-in and overview")
    try:
        widths = [int(width) for width in args.widths.split(",")]
    except ValueError:
        parser.error("--widths requires comma-separated integers")
    if any(width < 1 for width in widths):
        parser.error("--widths must be positive")
    reports = HERE / "reports"
    reports.mkdir(exist_ok=True)
    out = (reports / args.out).resolve()
    if out.parent != reports.resolve():
        parser.error("Use a single folder name for --out")
    out.mkdir(exist_ok=True)
    if args.ui:
        cc.UI_DIR = args.ui.resolve()
    script = HERE / "smoke.cjs"
    with contextlib.ExitStack() as stack:
        scenarios = ["stress" if args.stress else "populated"]
        if args.demo:
            scenarios = ["demo"]
        elif not args.populated:
            scenarios.append("empty")
        data = {
            "scenarios": [stack.enter_context(instance(s)) for s in scenarios],
            "widths": widths,
            "out": str(out),
            "quick": args.quick or args.demo,
            "strict": args.strict,
            "mutate": (args.mutate or args.deep),
            "deep": args.deep,
            "axe": args.axe,
        }
        print(f"Testing {cc.UI_DIR} -> {out}", flush=True)
        result = subprocess.run(
            ["node", str(script)],
            input=json.dumps(data),
            text=True,
            encoding="utf-8",
            cwd=HERE,
            check=False,
            timeout=max(240, len(widths) * len(scenarios) * 45),
        )
        return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
