#!/usr/bin/env python3
"""Production-mode multi-API, multi-worker stress and storage/fault drills.

Requires:
- Docker (starts a disposable postgres:16-alpine container with verified TLS)
- OpenSSL CLI
- psycopg (e.g. PYTHONPATH=%TEMP%\\pc-pg-driver)
- Built native pipecraft-agent / pipecraft-runner binaries (PIPECRAFT_AGENT or target/release)
- Bindable loopback port 443 (required by PIPECRAFT_PRODUCTION=1 mTLS validation)

Always tears down the disposable PostgreSQL container, listeners, worker
processes, and temporary directories on exit.
"""

from contextlib import ExitStack
import itertools
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import control
import control_center
import private_registry as pr
import reconcile_inventory
from test_control import OPENSSL


ROOT = HERE.parents[1]
ORDERS = ROOT / "crates/pipecraft-agent/fixtures/orders"
EXPECTED_CSV = (ORDERS / "expected.csv").read_bytes()
SCOPE = ("demo", "qa", "default")
PG_IMAGE = "postgres:16-alpine"


def resolve_agent_bin():
    env_path = os.environ.get("PIPECRAFT_AGENT")
    if env_path:
        path = Path(env_path).resolve(strict=True)
        return path
    name = "pipecraft-agent.exe" if os.name == "nt" else "pipecraft-agent"
    candidate = ROOT / "target/release" / name
    if not candidate.is_file():
        raise RuntimeError(f"Built agent binary not found at {candidate}; set PIPECRAFT_AGENT.")
    return candidate.resolve()


def docker(*args, env=None, input_bytes=None):
    return subprocess.run(
        ["docker", *args],
        check=True,
        input=input_bytes,
        capture_output=True,
        timeout=90,
        env=env,
    ).stdout.decode("utf-8", errors="replace").strip()


def mint_ca_and_certs(root, leaf_names):
    if not Path(OPENSSL).is_file() and shutil.which("openssl") is None:
        raise RuntimeError("OpenSSL CLI is required to mint test TLS certificates.")
    openssl = OPENSSL if Path(OPENSSL).is_file() else shutil.which("openssl")
    cnf = root / "ca.cnf"
    cnf.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="utf-8")
    ca_crt, ca_key = root / "ca.pem", root / "ca.key"
    subprocess.run(
        [openssl, "req", "-config", str(cnf), "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
         "-subj", "/CN=PipeCraft Stress CA", "-out", str(ca_crt), "-keyout", str(ca_key),
         "-addext", "subjectKeyIdentifier=hash",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        check=True, capture_output=True, timeout=30,
    )
    certs = {}
    for name in leaf_names:
        ext = root / f"{name}.ext"
        if name == "server":
            ext_text = (
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
                "authorityKeyIdentifier=keyid\n"
            )
        else:
            ext_text = (
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=clientAuth\n"
                "authorityKeyIdentifier=keyid\n"
            )
        ext.write_text(ext_text, encoding="utf-8")
        key = root / f"{name}.key"
        csr = root / f"{name}.csr"
        crt = root / f"{name}.pem"
        subprocess.run(
            [openssl, "req", "-config", str(cnf), "-new", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr)],
            check=True, capture_output=True, timeout=30,
        )
        subprocess.run(
            [openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
             "-CAcreateserial", "-days", "2", "-out", str(crt), "-extfile", str(ext)],
            check=True, capture_output=True, timeout=30,
        )
        certs[name] = (crt, key)
    return ca_crt, certs


def run_agent(exe, *args, cwd, env=None, success=True, timeout=60):
    res = subprocess.run(
        [str(exe), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if (res.returncode == 0) != success:
        raise AssertionError(
            f"pipecraft-agent {args[0]} returned {res.returncode} (expected success={success})\n"
            f"stdout: {res.stdout}\nstderr: {res.stderr}"
        )
    return res.stdout.strip()


def stop_worker(proc):
    if proc.poll() is not None:
        return proc.returncode
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        return proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=10)


class RoundRobinProxy:
    """L4 TCP pass-through round-robin proxy so mTLS reaches each API instance directly."""

    def __init__(self, listen_addr, backends):
        self.backends = list(backends)
        self._cycle = itertools.cycle(range(len(self.backends)))
        self._lock = threading.Lock()
        self.hits = [0] * len(self.backends)
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name == "posix":
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._sock.bind(listen_addr)
        except OSError as exc:
            self._sock.close()
            raise RuntimeError(
                f"Cannot bind {listen_addr[0]}:{listen_addr[1]} required for PIPECRAFT_PRODUCTION=1 mTLS: {exc}"
            ) from exc
        self._sock.listen(64)
        self._sock.settimeout(0.25)
        self._threads = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _pipe(self, src, dst):
        try:
            while True:
                data = src.recv(16384)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(self, client):
        with self._lock:
            idx = next(self._cycle)
            self.hits[idx] += 1
        backend = self.backends[idx]
        upstream = None
        try:
            upstream = socket.create_connection(backend, timeout=5)
            client.settimeout(None)
            upstream.settimeout(None)
            t1 = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=30)
            t2.join(timeout=30)
        except OSError:
            pass
        finally:
            for sock in (client, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(client,), daemon=True)
            t.start()
            self._threads.append(t)

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=3)
        for t in self._threads:
            t.join(timeout=2)


def make_tracking_handler(api_name, state, lock):
    """Wrap control.Handler to count 5xx responses and inject targeted fault drops."""

    class TrackingHandler(control.Handler):
        def reply(self, status, obj=None):
            with lock:
                state["requests"][api_name] += 1
                if status >= 500:
                    state["server_errors"].append((api_name, self.command, self.path, status, obj))
                drop_path = state.get("drop_permit_path")
                if status == 200 and drop_path and self.path == drop_path:
                    state["drop_permit_path"] = None
                    state["dropped_permit"].set()
                    self.close_connection = True
                    return
            super().reply(status, obj)

    return TrackingHandler


def wait_until(predicate, description, timeout=60, interval=0.15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {description}")


def configure_poll_seconds(cfg_path, seconds):
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["poll_seconds"] = seconds
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def run_reconcile_cli(root, authority_id, out_path):
    return subprocess.run(
        [sys.executable, "-B", str(HERE / "reconcile_inventory.py"),
         "--root", str(root), "--authority-id", authority_id, "--output", str(out_path)],
        capture_output=True, text=True, timeout=30,
    )


def main():
    if os.environ.get("PIPECRAFT_TEST_POSTGRES") != "1":
        raise RuntimeError("Set PIPECRAFT_TEST_POSTGRES=1 to run disposable PostgreSQL stress drills.")
    import psycopg
    from psycopg import sql

    exe = resolve_agent_bin()
    print(f"Using native agent: {exe}", flush=True)

    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pc-stress-"))).resolve()
        old_env = os.environ.copy()

        def restore_env():
            os.environ.clear()
            os.environ.update(old_env)

        stack.callback(restore_env)

        # 1. Start disposable PostgreSQL 16 with verified TLS on a random loopback port.
        admin_password = secrets.token_hex(20)
        owner_password = secrets.token_hex(20)
        pg_name = "pipecraft-stress-" + secrets.token_hex(6)
        container = docker(
            "run", "--rm", "-d", "--name", pg_name, "-e", "POSTGRES_PASSWORD",
            "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data", PG_IMAGE,
            env=dict(old_env, POSTGRES_PASSWORD=admin_password),
        )
        stack.callback(subprocess.run, ["docker", "rm", "-f", container],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        pg_port = int(docker("port", container, "5432/tcp").split(":")[-1])
        admin_dsn = dict(host="127.0.0.1", port=pg_port, user="postgres", password=admin_password,
                         dbname="postgres", connect_timeout=2, sslmode="disable")

        dbname = "stress_" + secrets.token_hex(6)
        wait_deadline = time.monotonic() + 45
        while True:
            try:
                with psycopg.connect(**admin_dsn, autocommit=True) as conn:
                    conn.execute(sql.SQL("CREATE USER ledger_stress PASSWORD {}").format(sql.Literal(owner_password)))
                    conn.execute(sql.SQL("CREATE DATABASE {} OWNER ledger_stress").format(sql.Identifier(dbname)))
                break
            except psycopg.OperationalError:
                if time.monotonic() > wait_deadline:
                    raise
                time.sleep(0.25)

        worker_names = [f"worker-{i}" for i in range(1, 5)]
        drill_workers = ["fault-seal", "fault-vol"]
        pki_dir = base / "pki"
        pki_dir.mkdir()
        ca_crt, certs = mint_ca_and_certs(
            pki_dir,
            ["server", "ci", "approver", *worker_names, *drill_workers],
        )
        srv_crt, srv_key = certs["server"]
        for fname, path in (("server.key", srv_key), ("server.crt", srv_crt)):
            docker(
                "exec", "-i", "-u", "postgres", container,
                "sh", "-ec", 'umask 077; cat > "$1"', "write", "/tmp/" + fname,
                input_bytes=path.read_bytes(),
            )
        with psycopg.connect(**admin_dsn, autocommit=True) as conn:
            conn.execute("ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt'")
            conn.execute("ALTER SYSTEM SET ssl_key_file = '/tmp/server.key'")
            conn.execute("ALTER SYSTEM SET ssl = on")
            conn.execute("SELECT pg_reload_conf()")

        tls_dsn = psycopg.conninfo.make_conninfo(
            host="127.0.0.1", port=pg_port, user="ledger_stress", password=owner_password,
            dbname=dbname, sslmode="verify-full", sslrootcert=ca_crt.as_posix(),
        )
        wait_deadline = time.monotonic() + 20
        while True:
            try:
                with psycopg.connect(tls_dsn):
                    break
            except psycopg.OperationalError:
                if time.monotonic() > wait_deadline:
                    raise
                time.sleep(0.15)
        dsn_file = base / "ledger.dsn"
        dsn_file.write_text(tls_dsn + "\n", encoding="utf-8")
        target = "@" + str(dsn_file)

        # Enable production mode for PostgreSQL ledger, registry, APIs, and workers.
        authority_id = secrets.token_hex(16)
        os.environ["PIPECRAFT_PRODUCTION"] = "1"
        os.environ["PIPECRAFT_AUTHORITY_ID"] = authority_id
        worker_env = dict(os.environ, PIPECRAFT_PRODUCTION="1")
        worker_env.pop("PIPECRAFT_AUTHORITY_ID", None)

        cli = control.parser()
        control.execute(cli.parse_args(["--db", target, "init-ledger"]))
        ledger_a = control.Ledger(target, lease=30, attempts=3)
        ledger_b = control.Ledger(target, lease=30, attempts=3)
        console_a = control_center.ControlCenterService(ledger_a)
        console_b = control_center.ControlCenterService(ledger_b)

        # 2. Start mTLS Private Registry in production mode.
        reg_dir = base / "private-registry"
        reg = pr.Registry(reg_dir).init()
        reg.allow("ci", "ci", SCOPE, "cert", pr.cert_der_from_pem(certs["ci"][0]))
        reg.allow("approver", "approver", SCOPE, "cert", pr.cert_der_from_pem(certs["approver"][0]))
        for name in (*worker_names, *drill_workers):
            reg.allow(name, "agent", SCOPE, "cert", pr.cert_der_from_pem(certs[name][0]), binding="v1")
        reg_tls = pr.tls_context(str(srv_crt), str(srv_key), str(ca_crt))
        reg_server = pr.Server(("127.0.0.1", 0), reg, tls=reg_tls)
        reg_port = reg_server.server_port
        reg_url = f"https://127.0.0.1:{reg_port}"
        reg_thread = threading.Thread(target=reg_server.serve_forever, daemon=True)
        reg_thread.start()
        stack.callback(reg_thread.join, 5)
        stack.callback(reg_server.server_close)
        stack.callback(reg_server.shutdown)

        # 3. Start 2 concurrent control.Server API instances behind https://127.0.0.1 (port 443).
        control_url = "https://127.0.0.1"
        control.execute(cli.parse_args([
            "--db", target, "allow-ci", "--runtime", "csv-v1", "--client-cert", str(certs["ci"][0]),
        ]))
        for name in (*worker_names, *drill_workers):
            control.execute(cli.parse_args([
                "--db", target, "allow", "--agent", name, "--client-cert", str(certs[name][0]),
            ]))

        api_tls = control.tls_context(cli.parse_args([
            "--db", target, "serve", "--cert", str(srv_crt), "--key", str(srv_key), "--ca", str(ca_crt),
        ]))
        tracker_lock = threading.Lock()
        tracker = {
            "requests": {"api_a": 0, "api_b": 0},
            "server_errors": [],
            "drop_permit_path": None,
            "dropped_permit": threading.Event(),
        }
        api_a = control.Server(("127.0.0.1", 0), ledger_a, tls=api_tls)
        api_a.RequestHandlerClass = make_tracking_handler("api_a", tracker, tracker_lock)
        api_b = control.Server(("127.0.0.1", 0), ledger_b, tls=api_tls)
        api_b.RequestHandlerClass = make_tracking_handler("api_b", tracker, tracker_lock)
        for srv in (api_a, api_b):
            t = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
            t.start()
            stack.callback(t.join, 5)
            stack.callback(srv.server_close)
            stack.callback(srv.shutdown)

        proxy = RoundRobinProxy(("127.0.0.1", 443), [api_a.server_address, api_b.server_address])
        stack.callback(proxy.close)
        print(f"Control APIs up on {api_a.server_address} & {api_b.server_address} via proxy :443; registry on {reg_url}", flush=True)

        # 4. Provision signing keys and publish/approve/register synthetic orders release via native CLI.
        rel_key, rel_pub = base / "release.key", base / "release.pub"
        app_key, app_pub = base / "approval.key", base / "approval.pub"
        run_agent(exe, "keygen", "--private", rel_key, "--public", rel_pub, cwd=base)
        run_agent(exe, "keygen", "--private", app_key, "--public", app_pub, cwd=base)

        def init_node(name, pem_name):
            node_dir = base / name
            run_agent(
                exe, "init", "--root", node_dir, "--agent", name,
                "--endpoint", control_url, "--private-registry-url", reg_url,
                cwd=base, env=worker_env,
            )
            trust = node_dir / "trust"
            shutil.copyfile(ca_crt, trust / "ca.pem")
            crt, key = certs[name]
            pem = trust / pem_name
            pem.write_bytes(crt.read_bytes() + key.read_bytes())
            if os.name == "posix":
                pem.chmod(0o600)
            shutil.copyfile(rel_pub, trust / "release.pub")
            shutil.copyfile(app_pub, trust / "approval.pub")
            configure_poll_seconds(node_dir / "agent.json", 1)
            return node_dir

        ci_dir = init_node("ci", "ci.pem")
        approver_dir = init_node("approver", "approver.pem")
        worker_dirs = {name: init_node(name, "client.pem") for name in worker_names}

        digest = json.loads(run_agent(
            exe, "pack", "--config", ci_dir / "agent.json",
            "--project", ORDERS / "project.flow.json", "--key", rel_key,
            cwd=base, env=worker_env,
        ))["digest"]
        run_agent(
            exe, "publish-private", "--config", ci_dir / "agent.json",
            "--digest", digest, "--from", ci_dir / "registry" / digest,
            "--registry-url", reg_url, cwd=base, env=worker_env,
        )
        run_agent(
            exe, "approve", "--config", approver_dir / "agent.json",
            "--digest", digest, "--key", app_key, "--registry-url", reg_url,
            cwd=base, env=worker_env,
        )
        run_agent(
            exe, "register-private", "--config", ci_dir / "agent.json",
            "--digest", digest, "--release-id", "orders-stress-v1",
            "--from", ci_dir / "registry" / digest,
            "--approval-dir", approver_dir / "registry" / digest,
            cwd=base, env=worker_env,
        )

        # 5. Peak concurrency test: 4 workers, 24 manual + scheduled runs, concurrent console queries, mid-burst drain.
        ledger_a.admin(cli.parse_args([
            "--db", target, "pool-policy", "--strategy", "round_robin",
            "--grace-seconds", "1", "--online-window", "30",
        ]))

        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        procs = {}

        def start_worker(name, cfg_path):
            p = subprocess.Popen(
                [str(exe), "serve", "--config", str(cfg_path)],
                cwd=base, env=worker_env,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                creationflags=flags,
            )
            stack.callback(lambda proc=p: stop_worker(proc))
            return p

        for name in worker_names:
            procs[name] = start_worker(name, worker_dirs[name] / "agent.json")

        wait_until(
            lambda: all(a["last_seen"] is not None for a in ledger_a.admin(cli.parse_args(["--db", target, "agents"]))
                        if a["agent"] in worker_names),
            "all 4 workers to register and poll",
            timeout=30,
        )

        query_stop = threading.Event()
        query_errors = []
        query_count = [0]

        def console_reader():
            idx = 0
            while not query_stop.is_set():
                svc = console_a if idx % 2 == 0 else console_b
                idx += 1
                try:
                    ov = svc.overview()
                    lr = svc.list_runs(limit=100)
                    assert "summary" in ov and "runs" in lr
                    query_count[0] += 2
                except Exception as exc:
                    query_errors.append(repr(exc))
                time.sleep(0.05)

        reader = threading.Thread(target=console_reader, daemon=True)
        reader.start()
        stack.callback(reader.join, 5)
        stack.callback(query_stop.set)

        # First batch: 16 manual + 4 scheduled = 20 runs.
        for i in range(1, 17):
            console_a.enqueue_run({"run_id": f"stress_{i:02d}", "digest": digest})
        for s in range(1, 5):
            console_b.create_schedule({
                "schedule_id": f"stress_sched_{s}", "digest": digest, "every_seconds": 86400,
            })
        ledger_a.tick()

        # Drain worker-4 mid-burst once it claims or completes a run (or after initial dispatch wave).
        drained_worker = "worker-4"
        wait_until(
            lambda: any(r["owner"] == drained_worker for r in console_a.list_runs(limit=100)["runs"])
            or sum(1 for r in console_a.list_runs(limit=100)["runs"] if r["state"] == "done") >= 4,
            "initial burst activity before draining worker-4",
            timeout=30,
        )
        ledger_b.admin(cli.parse_args(["--db", target, "drain", "--agent", drained_worker]))
        runs_at_drain = console_b.list_runs(limit=100)["runs"]
        allowed_drained_runs = {r["run_id"] for r in runs_at_drain if r["owner"] == drained_worker}

        # Enqueue final 4 manual runs AFTER draining worker-4 (total = 24 runs).
        for i in range(17, 21):
            console_b.enqueue_run({"run_id": f"stress_{i:02d}", "digest": digest})

        wait_until(
            lambda: len(console_a.list_runs(limit=100)["runs"]) == 24
            and all(r["state"] == "done" for r in console_a.list_runs(limit=100)["runs"]),
            "all 24 runs to complete",
            timeout=120,
        )
        query_stop.set()
        reader.join(timeout=5)

        all_runs = console_a.list_runs(limit=100)["runs"]
        assert len(all_runs) == 24, f"Expected 24 runs, got {len(all_runs)}"
        assert all(r["state"] == "done" for r in all_runs), "Not all runs reached done"
        assert all(r["attempt"] == 1 for r in all_runs), "Unexpected retry attempts during peak burst"
        assert not query_errors, f"Concurrent console query errors: {query_errors}"
        assert not tracker["server_errors"], f"Control API 5xx errors: {tracker['server_errors']}"
        assert tracker["requests"]["api_a"] > 0 and tracker["requests"]["api_b"] > 0, (
            f"Expected both APIs to serve traffic: {tracker['requests']}"
        )

        # Verify zero new runs accepted by drained worker after drain.
        final_drained_runs = {r["run_id"] for r in all_runs if r["owner"] == drained_worker}
        extra_drained = final_drained_runs - allowed_drained_runs
        assert not extra_drained, f"Drained worker {drained_worker} accepted new runs: {extra_drained}"
        for i in range(17, 21):
            owner = next(r["owner"] for r in all_runs if r["run_id"] == f"stress_{i:02d}")
            assert owner != drained_worker, f"Drained worker claimed post-drain run stress_{i:02d}"

        # Test active .agent.lock blocks reconcile_inventory.py BEFORE stopping worker-1.
        lock_out = base / "locked_inventory.json"
        lock_res = run_reconcile_cli(worker_dirs["worker-1"], authority_id, lock_out)
        assert lock_res.returncode != 0 and not lock_out.exists(), (
            "Expected reconcile_inventory.py to fail while worker-1 holds .agent.lock"
        )
        print("Verified active .agent.lock blocks reconcile_inventory.py", flush=True)

        # Stop all 4 workers cleanly and verify receipts + CSV outputs + reconcile_inventory.
        for name, proc in procs.items():
            rc = stop_worker(proc)
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            assert rc == 0, f"{name} exited with {rc}: {stderr}"

        receipts_seen = {}
        run_owners = {r["run_id"]: r["owner"] for r in all_runs}
        for name, wdir in worker_dirs.items():
            assert not (wdir / "journal/pending.json").exists(), f"Leftover pending.json on {name}"
            for rpath in (wdir / "journal").glob("*.receipt.json"):
                rid = rpath.name[:-len(".receipt.json")]
                assert rid not in receipts_seen, f"Duplicate receipt for {rid}"
                receipts_seen[rid] = name
                assert run_owners.get(rid) == name, f"Receipt owner mismatch for {rid}: {name} vs {run_owners.get(rid)}"
                csv_path = wdir / "output" / rid / "paid-orders.csv"
                assert csv_path.read_bytes() == EXPECTED_CSV, f"CSV mismatch for {rid} on {name}"
            inv = reconcile_inventory.collect(wdir, authority_id)
            assert inv["agent"] == name

        assert set(receipts_seen) == set(run_owners), "Receipt set does not match completed run set"
        print(
            f"Peak concurrency passed: 24/24 done, 0 duplicates, {query_count[0]} console queries, "
            f"API hits={tracker['requests']}, proxy={proxy.hits}, drained={drained_worker} "
            f"(kept {len(allowed_drained_runs)}, post-drain 0)",
            flush=True,
        )

        # 6. Storage-loss & corruption drills.
        # Drill A & B: missing output CSV after receipt and orphaned output directory fail reconcile_inventory.py.
        sample_owner = run_owners["stress_01"]
        missing_copy = base / "drill-missing-output"
        shutil.copytree(worker_dirs[sample_owner], missing_copy)
        (missing_copy / "output/stress_01/paid-orders.csv").unlink()
        missing_res = run_reconcile_cli(missing_copy, authority_id, base / "missing_inv.json")
        assert missing_res.returncode != 0, "Expected missing output CSV to fail reconcile_inventory.py"
        print("Drill passed: missing output CSV after receipt fails reconcile_inventory.py", flush=True)

        orphan_copy = base / "drill-orphan-output"
        shutil.copytree(worker_dirs[sample_owner], orphan_copy)
        orphan_dir = orphan_copy / "output/orphan_stray"
        orphan_dir.mkdir()
        (orphan_dir / "stray.csv").write_bytes(b"stray\n")
        orphan_res = run_reconcile_cli(orphan_copy, authority_id, base / "orphan_inv.json")
        assert orphan_res.returncode != 0, "Expected orphaned output directory to fail reconcile_inventory.py"
        print("Drill passed: orphaned output directory fails reconcile_inventory.py", flush=True)

        # Drill C: swapped volume.id fails control registration (host_mismatch).
        vol_dir = init_node("fault-vol", "client.pem")
        orig_vol = (vol_dir / "volume.id").read_text(encoding="ascii")
        run_agent(exe, "serve", "--config", vol_dir / "agent.json", "--once", cwd=base, env=worker_env)
        (vol_dir / "volume.id").write_text("b" * 32, encoding="ascii")
        run_agent(exe, "serve", "--config", vol_dir / "agent.json", "--once",
                  cwd=base, env=worker_env, success=False)
        agent_row = next(
            a for a in ledger_a.admin(cli.parse_args(["--db", target, "agents"])) if a["agent"] == "fault-vol"
        )
        assert agent_row["volume"] == orig_vol, "Control plane accepted swapped volume.id"
        print("Drill passed: swapped volume.id fails control registration", flush=True)

        # Drill D, E & F: seal corruption, swapped volume.id recovery, truncated pending.json.
        # Drain normal workers so only fault-seal claims the targeted drill run.
        for name in worker_names:
            ledger_a.admin(cli.parse_args(["--db", target, "drain", "--agent", name]))
        seal_dir = init_node("fault-seal", "client.pem")
        console_a.enqueue_run({"run_id": "drill_seal", "digest": digest})
        with tracker_lock:
            tracker["drop_permit_path"] = "/runs/drill_seal/permit"
            tracker["dropped_permit"].clear()
        run_agent(exe, "serve", "--config", seal_dir / "agent.json", "--once",
                  cwd=base, env=worker_env, success=False)
        assert tracker["dropped_permit"].is_set(), "Fault hook did not intercept permit reply"
        assert ledger_a.admin(cli.parse_args(["--db", target, "show", "--run-id", "drill_seal"]))["state"] == "committing"
        pending_path = seal_dir / "journal/pending.json"
        pending_bytes = pending_path.read_bytes()
        pending_obj = json.loads(pending_bytes)
        seal_path = seal_dir / "sealed" / pending_obj["seal"]
        orig_seal = seal_path.read_bytes()
        orig_seal_vol = (seal_dir / "volume.id").read_text(encoding="ascii")

        # Drill D: swapped volume.id fails local recovery before seal corruption.
        (seal_dir / "volume.id").write_text("c" * 32, encoding="ascii")
        run_agent(exe, "serve", "--config", seal_dir / "agent.json", "--once",
                  cwd=base, env=worker_env, success=False)
        assert not (seal_dir / "output/drill_seal/paid-orders.csv").exists()
        assert not (seal_dir / "journal/drill_seal.receipt.json").exists()
        (seal_dir / "volume.id").write_text(orig_seal_vol, encoding="ascii")
        print("Drill passed: swapped volume.id fails local recovery", flush=True)

        # Drill E: corrupted sealed/<seal> blocks publication.
        seal_path.write_bytes(bytes([orig_seal[0] ^ 0xFF]) + orig_seal[1:])
        run_agent(exe, "serve", "--config", seal_dir / "agent.json", "--once",
                  cwd=base, env=worker_env, success=False)
        assert pending_path.exists(), "Corrupted seal unexpectedly cleared pending.json"
        assert not (seal_dir / "output/drill_seal/paid-orders.csv").exists(), "Corrupted seal was published"
        assert not (seal_dir / "journal/drill_seal.receipt.json").exists(), "Corrupted seal produced receipt"
        print("Drill passed: corrupted sealed/<seal> blocks publication", flush=True)

        # Drill F: truncated journal/pending.json blocks claims and recovery.
        pending_path.write_bytes(b'{"job":')
        console_a.enqueue_run({"run_id": "drill_after_trunc", "digest": digest})
        run_agent(exe, "serve", "--config", seal_dir / "agent.json", "--once",
                  cwd=base, env=worker_env, success=False)
        after_trunc = ledger_a.admin(cli.parse_args(["--db", target, "show", "--run-id", "drill_after_trunc"]))
        assert after_trunc["state"] == "queued", "Worker claimed a new run despite truncated pending.json"
        assert not (seal_dir / "output/drill_after_trunc/paid-orders.csv").exists()
        print("Drill passed: truncated journal/pending.json blocks claims/recovery", flush=True)

        # Verify no API 5xx errors occurred across fault drills either.
        assert not tracker["server_errors"], f"Unexpected API 5xx errors: {tracker['server_errors']}"
        print("ALL STRESS AND FAULT DRILLS PASSED.", flush=True)


if __name__ == "__main__":
    main()
