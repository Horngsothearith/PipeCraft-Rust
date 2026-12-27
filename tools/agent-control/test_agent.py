"""Optional end-to-end tests. PIPECRAFT_AGENT must name a built agent with its sibling runner."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

import control
from test_control import OPENSSL, SCOPE, SECRET, mint_certificates, serving


AGENT = os.environ.get("PIPECRAFT_AGENT")
FIXTURES = (Path(__file__).resolve().parent / "../../crates/pipecraft-agent/fixtures").resolve()
ORDERS = FIXTURES / "orders"


class DropPermitRequest(control.Handler):
    def do_POST(self):
        if self.path == "/runs/job/permit":
            self.server.RequestHandlerClass = control.Handler
            self.close_connection = True
            return
        super().do_POST()


@unittest.skipUnless(AGENT, "set PIPECRAFT_AGENT to the built executable")
class AgentTests(unittest.TestCase):
    def setUp(self):
        self.exe = Path(AGENT).resolve(strict=True)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "worker"
        self.config = self.root / "agent.json"
        self.output = self.root / "output" / "job" / "paid-orders.csv"
        self.db = control.Ledger(self.base / "control.db")
        self.cli = control.parser()

    def agent(self, *args, success=True):
        result = subprocess.run([self.exe, *args], cwd=self.base, capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(result.returncode == 0, success,
                         f"{args[0]} returned {result.returncode}\n{result.stdout}\n{result.stderr}")
        return result.stdout

    def admin(self, *args):
        return self.db.admin(self.cli.parse_args(["--db", str(self.db.path), *args]))

    def start(self, *, https=False, handler=control.Handler, approve=True, fixture=ORDERS,
              binding="v1"):
        if https:
            tls = mint_certificates(self.base, self.db.path, "node1")
        else:
            tls = None
            self.db.allow("node1", SCOPE, "token", SECRET)
        server = serving(self.db, tls, handler)
        host, port = server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        endpoint = f"{'https' if https else 'http'}://{host}:{port}"
        self.agent("init", "--root", self.root, "--agent", "node1", "--endpoint", endpoint,
                   *([] if https else ["--dev-loopback"]))
        trust = self.root / "trust"
        if https:
            (trust / "ca.pem").write_bytes((self.base / "ca.crt").read_bytes())
            secret = trust / "client.pem"
            secret.write_bytes((self.base / "worker.crt").read_bytes() +
                               (self.base / "worker.key").read_bytes())
        else:
            secret = trust / "token"
            secret.write_bytes(SECRET)
        if os.name == "posix":
            secret.chmod(0o600)
        for role in ("release", "approval"):
            self.agent("keygen", "--private", self.base / (role + ".key"),
                       "--public", trust / (role + ".pub"))
        packed = self.agent("pack", "--config", self.config, "--project", fixture / "project.flow.json",
                            "--key", self.base / "release.key")
        self.digest = json.loads(packed)["digest"]
        if approve:
            self.agent("approve", "--config", self.config, "--digest", self.digest,
                       "--key", self.base / "approval.key")
        self.admin("enqueue", "--run-id", "job", "--digest", self.digest, "--binding", binding)

    def once(self, success=True):
        self.agent("serve", "--config", self.config, "--once", success=success)

    def state(self):
        return self.admin("show", "--run-id", "job")["state"]

    def verify_publication(self):
        self.assertEqual(self.state(), "done")
        journal = self.root / "journal"
        self.assertFalse((journal / "pending.json").exists())
        receipt = json.loads((journal / "job.receipt.json").read_bytes())
        self.assertEqual(receipt["counts"], {"rows": 9, "rejected": 3})
        self.assertEqual(self.output.read_bytes(), (ORDERS / "expected.csv").read_bytes())
        self.assertEqual(list((self.root / "output").rglob("*.csv")), [self.output])
        self.assertEqual([e["action"] for e in self.admin("events") if e["run_id"] == "job"],
                         ["done", "committing", "claimed", "enqueued"])
        for sentinel in (b"paid-orders.csv", b"101,NORTH", b"paidStatus=Paid"):
            self.assertNotIn(sentinel, self.db.path.read_bytes())

    @unittest.skipUnless(Path(OPENSSL).is_file(), "OpenSSL CLI required to mint test certificates")
    def test_mutual_tls_csv(self):
        self.start(https=True)
        self.once()
        self.verify_publication()

    def test_dev_loopback_csv(self):
        self.start()
        self.once()
        self.verify_publication()

    def test_foreground_polling_lock_and_stop(self):
        self.start()
        self.admin("schedule", "--schedule-id", "daily", "--digest", self.digest,
                   "--every-seconds", "86400")
        args = [self.exe, "serve", "--config", self.config]
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        with subprocess.Popen(args, cwd=self.base, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, creationflags=flags) as process:
            try:
                until = time.monotonic() + 35
                while time.monotonic() < until and process.poll() is None:
                    runs = self.admin("list")
                    if len(runs) == 2 and all(run["state"] == "done" for run in runs):
                        break
                    time.sleep(0.1)
                else:
                    self.fail("no completion of both manual and scheduled jobs")
                self.once(success=False)  # the daemon owns the state lock
                for run in runs:
                    target = self.root / "output" / run["run_id"] / "paid-orders.csv"
                    self.assertEqual(target.read_bytes(), (ORDERS / "expected.csv").read_bytes())
                process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=12)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertEqual(len(stdout.splitlines()), 2)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        self.once()  # the restarted agent owns the same volume and finds no work
        self.assertEqual(len(self.admin("list")), 2)

    def test_wrong_binding_remains_queued(self):
        self.start(binding="v2")
        self.once()
        run = self.admin("show", "--run-id", "job")
        self.assertEqual((run["state"], run["attempt"], run["owner"]), ("queued", 0, None))
        self.assertEqual(self.admin("agents")[0]["binding"], "v1")
        self.assertFalse(self.output.exists())

    def check_invalid_release(self):
        self.once(success=False)
        run = self.admin("show", "--run-id", "job")
        self.assertEqual((run["state"], run["code"]), ("failed", "invalid_release"))
        self.assertFalse(self.output.exists())

    def test_missing_approval(self):
        self.start(approve=False)
        self.check_invalid_release()

    def test_modified_project(self):
        self.start()
        # Keep the graph valid. An otherwise harmless edit must break the digest.
        project = self.root / "registry" / self.digest / "project.flow.json"
        project.write_bytes(project.read_bytes() + b"\n")
        self.check_invalid_release()

    def test_cancel_wins_before_permit(self):
        test = self

        class Cancel(control.Handler):
            def dispatch(self):
                if self.path == "/runs/job/permit":
                    test.admin("cancel", "--run-id", "job")
                return super().dispatch()

        self.start(handler=Cancel)
        self.once(success=False)
        self.assertEqual(self.state(), "cancelled")
        self.assertFalse(self.output.exists())
        self.once()
        self.assertFalse(self.output.exists())

    def test_lost_permit_request(self):
        self.start(handler=DropPermitRequest)
        self.once(success=False)
        self.assertEqual(self.state(), "running")
        self.assertFalse(self.output.exists())
        self.once()
        self.verify_publication()

    def test_expired_run_reuses_original_unicode_input(self):
        fixture = FIXTURES / "unicode"
        now = 1000
        self.db.clock = lambda: now
        self.start(handler=DropPermitRequest, fixture=fixture)
        self.agent("stage-input", "--config", self.config, "--input", fixture / "international.csv")
        self.once(success=False)
        self.assertEqual(self.state(), "running")
        target = self.root / "output" / "job" / "international.csv"
        self.assertFalse(target.exists())
        # Publish a new version to the landing directory while the first lease expires.
        changed = self.base / "international.csv"
        changed.write_bytes(b"ID,City,Name\r\n4,next,version\r\n")
        self.agent("stage-input", "--config", self.config, "--input", changed)
        now += self.db.lease + 1
        self.db.tick()
        self.assertEqual(self.state(), "queued")
        self.once()
        run = self.admin("show", "--run-id", "job")
        self.assertEqual((run["state"], run["attempt"]), ("done", 2))
        self.assertEqual(target.read_bytes(), (fixture / "expected.csv").read_bytes())
        self.assertEqual((self.root / "input" / changed.name).read_bytes(), changed.read_bytes())
        self.assertEqual(list((self.root / "output").rglob("*.csv")), [target])

    def drop_reply(self, operation):
        class DropReply(control.Handler):
            def reply(self, status, obj=None):
                if status == 200 and self.path == "/runs/job/" + operation:
                    # The ledger committed. Close the socket before returning any bytes.
                    self.server.RequestHandlerClass = control.Handler
                    self.close_connection = True
                    return
                super().reply(status, obj)

        self.start(handler=DropReply)
        self.once(success=False)
        self.assertEqual(self.output.exists(), operation == "finish")

    def test_lost_permit_reply(self):
        self.drop_reply("permit")
        self.assertEqual(self.state(), "committing")
        self.once()
        self.verify_publication()

    def test_lost_finish_reply(self):
        self.drop_reply("finish")
        self.assertEqual(self.state(), "done")
        before = self.output.stat()
        self.once()
        self.verify_publication()
        self.assertEqual(self.output.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(self.output.stat().st_ino, before.st_ino)

    def test_mismatch_after_lost_finish_reply_blocks_new_claims(self):
        self.drop_reply("finish")
        self.assertEqual(self.state(), "done")
        changed = b"changed after publication\n"
        self.output.write_bytes(changed)
        self.admin("enqueue", "--run-id", "next", "--digest", self.digest)
        for _ in range(2):
            self.once(success=False)
            self.assertEqual(self.output.read_bytes(), changed)
            self.assertEqual(self.admin("show", "--run-id", "next")["state"], "queued")
            self.assertEqual(list((self.root / "output").rglob("*.csv")), [self.output])


if __name__ == "__main__":
    unittest.main()
