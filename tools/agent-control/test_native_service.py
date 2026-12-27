"""Native service preflight tests plus opt-in Linux lifecycle checks in an isolated container."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import control
from test_agent import AGENT, ORDERS
from test_control import OPENSSL, mint_certificates


DEPLOY_AGENT = Path(__file__).resolve().parents[2] / "deploy/agent"
qualification = runpy.run_path(str(DEPLOY_AGENT / "qualify-service.py"))


class QualificationEvidence(unittest.TestCase):
    def _make_worker(self, *, allow_db=False):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        for folder in ("journal", "output", "sealed"):
            (root / folder).mkdir()
        volume = "a" * 32
        (root / "volume.id").write_text(volume, encoding="ascii")
        cfg = {
            "agent": "node1",
            "scope": {"tenant": "demo", "environment": "qa", "pool": "default", "binding": "v1"},
            "endpoint": "https://127.0.0.1",
            "dev_loopback": False,
            "allow_db": allow_db,
            "private_registry_url": "https://127.0.0.1:9444",
        }
        (root / "agent.json").write_text(json.dumps(cfg), encoding="utf-8")
        return root, cfg, volume

    def test_evidence_needs_real_transition_and_unmodified_output(self):
        verify = qualification["verify"]
        before = dict(phase="published", platform=sys.platform, boot="old", invocation="first",
                      config="config", volume="volume", run_id="sample", attempt=1,
                      receipt="receipt", inode=123, modified=100)
        second = dict(before, invocation="second")
        verify(before, second, "restart")
        verify(before, dict(second, boot="new"), "reboot")
        for row, transition in [(before, "restart"), (second, "reboot"),
                                (dict(second, volume="replacement"), "restart"),
                                (dict(second, receipt="different"), "restart"),
                                (dict(second, modified=101), "restart"),
                                (dict(second, inode=456), "restart")]:
            with self.assertRaises(qualification["QualificationError"]):
                verify(before, row, transition)

    def test_custom_csv_digest_and_output_file(self):
        root, cfg, volume = self._make_worker(allow_db=False)
        payload = b"id,name\n1,alice\n"
        digest = "c" * 64
        out_hash = hashlib.sha256(payload).hexdigest()
        seal = "1" * 32
        out_dir = root / "output/custom_run"
        out_dir.mkdir()
        (out_dir / "custom.csv").write_bytes(payload)
        record = {
            "agent": cfg["agent"], "volume": volume, "scope": cfg["scope"],
            "authority": cfg["endpoint"], "phase": "published", "file": "custom.csv",
            "seal": seal, "output_sha256": out_hash, "counts": {"rows": 1, "rejected": 0},
            "job": {"run_id": "custom_run", "binding": "v1", "runtime": "csv-v1",
                    "attempt": 1, "digest": digest, "lease_seconds": 60},
        }
        (root / "journal/custom_run.receipt.json").write_text(json.dumps(record), encoding="utf-8")
        ev = qualification["evidence"](root, "custom_run", "published", mode="csv",
                                       digest=digest, output_file="custom.csv")
        self.assertEqual(ev["mode"], "csv")
        self.assertEqual(ev["digest"], digest)
        self.assertEqual(ev["output_file"], "custom.csv")
        self.assertEqual(ev["output_sha256"], out_hash)
        # Default synthetic CSV mode rejects custom digest/file.
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published", output_file="custom.csv")
        # Mismatched digest or output file rejected.
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published", digest="d" * 64, output_file="custom.csv")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published", digest=digest, output_file="other.csv")
        # --database-records forbidden in CSV mode.
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published", digest=digest,
                                      database_records=root / "db.json")
        # Corrupted output CSV rejected.
        (out_dir / "custom.csv").write_bytes(b"corrupt\n")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "custom_run", "published", digest=digest, output_file="custom.csv")

    def test_db_qualification_evidence_and_database_records(self):
        root, cfg, volume = self._make_worker(allow_db=True)
        digest = "e" * 64
        out_hash = hashlib.sha256(b"snapshot-bytes").hexdigest()
        snap_hash = "9" * 64
        seal = "2" * 32
        proof = {"installation": "inst-prod-01", "snapshot_sha256": snap_hash, "source_rows": 12}
        record = {
            "agent": cfg["agent"], "volume": volume, "scope": cfg["scope"],
            "authority": cfg["endpoint"], "phase": "published", "file": "db:warehouse/public.orders",
            "seal": seal, "output_sha256": out_hash, "counts": {"rows": 10, "rejected": 2},
            "database": proof,
            "job": {"run_id": "db_run", "binding": "v1", "runtime": "db-v1",
                    "attempt": 1, "digest": digest, "lease_seconds": 60},
        }
        (root / "journal/db_run.receipt.json").write_text(json.dumps(record), encoding="utf-8")
        db_row = {
            "run_id": "db_run",
            "output_id": record["file"],
            "binding": "v1",
            "release_sha256": digest,
            "output_sha256": out_hash,
            "row_count": 10,
            "installation_id": proof["installation"],
            "snapshot_sha256": snap_hash,
            "source_rows": 12,
        }
        db_records = root / "db_records.json"
        db_records.write_text(json.dumps([db_row]), encoding="utf-8")

        before = qualification["evidence"](root, "db_run", "published", mode="db",
                                           digest=digest, database_records=db_records)
        self.assertEqual(before["mode"], "db")
        self.assertEqual(before["database_installation"], proof["installation"])
        self.assertEqual(before["source_rows"], 12)
        self.assertNotIn("inode", before)
        # verify() in db mode enforces receipt stability without requiring inode/modified.
        after = dict(before, platform=sys.platform, boot="old", invocation="second")
        qualification["verify"](dict(before, platform=sys.platform, boot="old", invocation="first"),
                                after, "restart")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["verify"](dict(before, platform=sys.platform, boot="old", invocation="first"),
                                    dict(after, receipt="changed"), "restart")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["verify"](dict(before, platform=sys.platform, boot="old", invocation="first"),
                                    dict(after, snapshot_sha256="8" * 64), "restart")

        # Mismatched, missing, or duplicate database records must fail.
        for bad in ([], [dict(db_row, installation_id="other")], [dict(db_row, row_count=99)],
                    [dict(db_row, source_rows=0)], [dict(db_row, snapshot_sha256="0" * 64)],
                    [db_row, db_row]):
            db_records.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(qualification["QualificationError"]):
                qualification["evidence"](root, "db_run", "published", mode="db",
                                          digest=digest, database_records=db_records)

        # Prepared DB run rejects an already-present destination receipt and validates sealed hash.
        (root / "journal/db_run.receipt.json").unlink()
        (root / "sealed" / seal).write_bytes(b"snapshot-bytes")
        (root / "journal/pending.json").write_text(json.dumps(dict(record, phase="prepared")), encoding="utf-8")
        db_records.write_text(json.dumps([db_row]), encoding="utf-8")
        with self.assertRaises(qualification["QualificationError"]):
            qualification["evidence"](root, "db_run", "prepared", mode="db",
                                      digest=digest, database_records=db_records)
        db_records.write_text(json.dumps([]), encoding="utf-8")
        prep = qualification["evidence"](root, "db_run", "prepared", mode="db",
                                         digest=digest, database_records=db_records)
        self.assertEqual(prep["phase"], "prepared")

    @unittest.skipUnless(AGENT, "set PIPECRAFT_AGENT to test installer upgrade check")
    def test_installer_upgrade_check_only(self):
        bin_dir = Path(AGENT).resolve(strict=True).parent
        if sys.platform == "win32":
            script = DEPLOY_AGENT / "install-windows.ps1"
            ps = shutil.which("powershell.exe") or str(
                Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            )
            res = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                 "-Binaries", str(bin_dir), "-Upgrade", "-CheckOnly"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("Upgrade preflight passed", res.stdout)
            with tempfile.TemporaryDirectory() as missing:
                bad = subprocess.run(
                    [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                     "-Binaries", missing, "-Upgrade", "-CheckOnly"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(bad.returncode, 0)
        elif sys.platform == "linux":
            script = DEPLOY_AGENT / "install-linux.sh"
            res = subprocess.run(
                ["sh", str(script), "--check", "--upgrade", str(bin_dir)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("Upgrade preflight passed", res.stdout)
            with tempfile.TemporaryDirectory() as missing:
                bad = subprocess.run(
                    ["sh", str(script), "--check", "--upgrade", missing],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(bad.returncode, 0)


@unittest.skipUnless(AGENT and Path(OPENSSL).is_file(), "build agent and install OpenSSL")
class NativeService(unittest.TestCase):
    def setUp(self):
        self.exe = Path(AGENT).resolve(strict=True)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.registry = self.base / "registry"
        self.registry.mkdir(mode=0o700)
        self.worker = self.base / "worker"
        self.config = self.worker / "agent.json"
        self.trust = self.worker / "trust"
        self.agent("init", "--root", self.worker, "--endpoint", "https://127.0.0.1",
                   "--private-registry", self.registry)
        self.ledger = control.Ledger(self.base / "fixture.db")
        self.tls = mint_certificates(self.base, self.ledger.path, "node1")
        shutil.copyfile(self.base / "ca.crt", self.trust / "ca.pem")
        pem = self.trust / "client.pem"
        pem.write_bytes((self.base / "worker.crt").read_bytes() +
                        (self.base / "worker.key").read_bytes())
        pem.chmod(0o600)
        for role in ("release", "approval"):
            self.agent("keygen", "--private", self.base / (role + ".key"),
                       "--public", self.trust / (role + ".pub"))

    def agent(self, *args, success=True, env=None):
        p = subprocess.run([self.exe, *args], check=False, capture_output=True, timeout=30,
                           env=env, cwd=self.base)
        self.assertEqual(p.returncode == 0, success, (args[0], p.stderr))
        return p.stdout

    def test_offline_checks_and_malformed_provisioning(self):
        check = ("service-check", "--config", self.config)
        self.agent(*check)
        self.assertEqual(list((self.worker / "work").iterdir()), [])
        self.assertEqual(list((self.worker / "journal").iterdir()), [])
        self.assertEqual(list((self.worker / "output").iterdir()), [])
        for name, invalid in (("ca.pem", b"bogus"), ("client.pem", b"bogus"),
                              ("approval.pub", (self.trust / "release.pub").read_bytes()),
                              ("release.pub", bytes(32))):
            f = self.trust / name
            good = f.read_bytes()
            f.write_bytes(invalid)
            self.agent(*check, success=False)
            f.write_bytes(good)
        if os.name == "posix":
            (self.trust / "client.pem").chmod(0o644)
            self.agent(*check, success=False)
            (self.trust / "client.pem").chmod(0o600)
        (self.trust / "token").write_bytes(b"development-only")
        self.agent(*check, success=False)
        (self.trust / "token").unlink()
        cfg = json.loads(self.config.read_bytes())
        del cfg["private_registry"]
        self.config.write_text(json.dumps(cfg))
        self.agent(*check, success=False)

    def test_db_needs_real_profile_secret_and_ca(self):
        cfg = json.loads(self.config.read_bytes())
        cfg["allow_db"] = True
        self.config.write_text(json.dumps(cfg))
        check = ("service-check", "--config", self.config)
        self.agent(*check, success=False)
        db = self.worker / "connections/reader.db.json"
        profile = dict(name="reader", provider="PostgreSQL", host="127.0.0.1",
                       database="test", username="reader", passwordEnv="PC_TEST_PASSWORD", useTls=True)
        db.write_text(json.dumps(profile))
        db.chmod(0o600)
        env = dict(os.environ, PGSSLROOTCERT=str(self.trust / "ca.pem"))
        env.pop("PC_TEST_PASSWORD", None)
        self.agent(*check, success=False, env=env)
        env["PC_TEST_PASSWORD"] = "temporary-only"
        self.agent(*check, env=env)
        self.agent(*check, success=False, env=dict(env, PGSSLROOTCERT=str(self.base / "missing")))
        db.write_text(json.dumps(dict(profile, useTls=False)))
        self.agent(*check, success=False, env=env)

    @unittest.skipUnless(sys.platform == "linux" and os.environ.get("PIPECRAFT_TEST_LINUX_SERVICE") == "1",
                         "run in the isolated Linux service test container")
    def test_linux_service_interrupted_grant_and_clean_restart(self):
        # No live endpoint. Only bind 443 inside a network namespace with
        # exclusively loopback and no other interfaces.
        import pwd
        self.assertEqual(pwd.getpwuid(os.geteuid()).pw_name, "pipecraft-agent")
        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual([name for _, name in socket.if_nameindex()], ["lo"])
        author = self.base / "author"
        self.agent("init", "--root", author)
        for name in ("release.pub", "approval.pub"):
            shutil.copyfile(self.trust / name, author / "trust" / name)
        digest = json.loads(self.agent("pack", "--config", author / "agent.json",
                                       "--project", ORDERS / "project.flow.json",
                                       "--key", self.base / "release.key"))["digest"]
        self.agent("approve", "--config", author / "agent.json", "--digest", digest,
                   "--key", self.base / "approval.key")
        shutil.copytree(author / "registry" / digest, self.registry / digest)
        cli = control.parser()

        def admin(*args):
            return self.ledger.admin(cli.parse_args(["--db", str(self.ledger.path), *args]))

        admin("enqueue", "--run-id", "qualification", "--digest", digest)
        permitted = threading.Event()
        release = threading.Event()

        class InterruptPermit(control.Handler):
            def reply(self, status, obj=None):
                if status == 200 and self.path == "/runs/qualification/permit":
                    permitted.set()
                    release.wait(15)
                    self.close_connection = True
                    return
                super().reply(status, obj)

        control_api = control.Server(("127.0.0.1", 443), self.ledger, tls=self.tls)
        control_api.RequestHandlerClass = InterruptPermit
        thread = threading.Thread(target=control_api.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(control_api.server_close)
        self.addCleanup(control_api.shutdown)
        self.addCleanup(release.set)
        notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(notify.close)
        notify.settimeout(15)
        notify_path = str(self.base / "notify")
        notify.bind(notify_path)
        env = dict(os.environ, NOTIFY_SOCKET=notify_path, PIPECRAFT_PRODUCTION="1")

        def stop_if_needed(proc):
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

        def start_service():
            proc = subprocess.Popen([self.exe, "service", "--config", self.config],
                                    cwd=self.base, env=env)
            self.addCleanup(stop_if_needed, proc)
            self.assertIn(b"READY=1", notify.recv(256))
            return proc

        def stop_service(proc):
            proc.terminate()
            self.assertEqual(proc.wait(timeout=12), 0)
            self.assertIn(b"STOPPING=1", notify.recv(256))

        proc = start_service()
        self.assertTrue(permitted.wait(12))
        self.assertEqual(admin("show", "--run-id", "qualification")["state"], "committing")
        self.agent("service-check", "--config", self.config, success=False)
        proc.kill()
        proc.wait(timeout=10)
        release.set()
        pending = self.worker / "journal/pending.json"
        output = self.worker / "output/qualification/paid-orders.csv"
        receipt = self.worker / "journal/qualification.receipt.json"
        self.assertEqual(json.loads(pending.read_bytes())["phase"], "prepared")
        self.assertFalse(output.exists())
        before = qualification["evidence"](self.worker, "qualification", "prepared")

        proc = start_service()
        until = time.monotonic() + 15
        while pending.exists() and time.monotonic() < until:
            time.sleep(0.1)
        self.assertFalse(pending.exists())
        self.assertEqual(output.read_bytes(), (ORDERS / "expected.csv").read_bytes())
        self.assertEqual(admin("show", "--run-id", "qualification")["state"], "done")
        after = qualification["evidence"](self.worker, "qualification", "published")
        qualification["verify"](dict(before, platform=sys.platform, boot="same", invocation="first"),
                                dict(after, platform=sys.platform, boot="same", invocation="second"),
                                "restart")
        stop_service(proc)
        evidence = receipt.read_bytes(), output.stat().st_ino, output.stat().st_mtime_ns
        proc = start_service()
        stop_service(proc)
        self.assertEqual(evidence, (receipt.read_bytes(), output.stat().st_ino, output.stat().st_mtime_ns))
        self.assertEqual(after, qualification["evidence"](self.worker, "qualification", "published"))
        self.assertEqual([e["action"] for e in admin("events") if e["run_id"] == "qualification"],
                         ["done", "committing", "claimed", "enqueued"])
        self.agent("service-check", "--config", self.config)


if __name__ == "__main__":
    unittest.main()
