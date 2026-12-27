"""Black-box tests for the signed release workflow, no control server needed."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_agent import AGENT, FIXTURES


@unittest.skipUnless(AGENT, "set PIPECRAFT_AGENT to the built executable")
class OfflineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.exe = Path(AGENT).resolve(strict=True)
        self.base = Path(temp.name).resolve()
        self.author = self.base / "signing"
        self.worker = self.base / "agent Ω"
        self.cfg = self.worker / "agent.json"
        for root in [self.author, self.worker]:
            self.call("init", "--root", root)
        for name in ["release", "approval"]:
            public = self.author / "trust" / (name + ".pub")
            self.call("keygen", "--private", name + ".key", "--public", public)
            shutil.copyfile(public, self.worker / "trust" / public.name)

    def call(self, *args, success=True):
        p = subprocess.run([self.exe, *args], cwd=self.base, capture_output=True, timeout=30)
        self.assertEqual(p.returncode == 0, success, (p.stdout, p.stderr))
        return p.stdout

    def sign(self, case="orders"):
        cfg = self.author / "agent.json"
        project = FIXTURES / case / "project.flow.json"
        digest = json.loads(self.call("pack", "--config", cfg, "--key", "release.key",
                                      "--project", project))["digest"]
        self.assertEqual(digest, hashlib.sha256(project.read_bytes()).hexdigest())
        self.call("approve", "--config", cfg, "--key", "approval.key", "--digest", digest)
        return digest

    def install(self, digest, success=True):
        self.call("install-release", "--config", self.cfg, "--digest", digest,
                  "--from", self.author / "registry" / digest, success=success)

    def execute(self, digest, name="job", success=True):
        return self.call("run", "--config", self.cfg, "--digest", digest,
                         "--run-id", name, success=success)

    def test_each_fixture_and_idempotent_local_execution(self):
        for case, filename, rows in [("orders", "paid-orders.csv", 9),
                                     ("regional", "regional-sales.csv", 4),
                                     ("unicode", "international.csv", 3)]:
            with self.subTest(case=case):
                digest = self.sign(case)
                self.install(digest)
                self.install(digest)
                if case == "unicode":
                    self.call("stage-input", "--config", self.cfg, "--input", FIXTURES / case / filename)
                report = self.execute(digest, case)
                self.assertEqual(json.loads(report)["rows"], rows)
                target = self.worker / "output" / case / filename
                self.assertEqual(target.read_bytes(), (FIXTURES / case / "expected.csv").read_bytes())
                modified = target.stat().st_mtime_ns
                self.assertEqual(self.execute(digest, case), report)
                self.assertEqual(target.stat().st_mtime_ns, modified)
                self.assertEqual(list(target.parent.iterdir()), [target])
                self.assertEqual(list((self.worker / "work").iterdir()), [])
        self.execute(digest, "orders", success=False)

    def test_import_rejects_untrusted_or_modified_records(self):
        digest = self.sign()
        bundle = self.author / "registry" / digest
        for name in ("release.json", "approval.json"):
            path = bundle / name
            original = path.read_bytes()
            item = json.loads(original)
            item["signature"] = "00" * 64
            path.write_text(json.dumps(item), encoding="utf-8")
            self.install(digest, success=False)
            self.assertFalse((self.worker / "registry" / digest).exists())
            path.write_bytes(original)
        # Only the three fixed files may be copied. Never consume a key from the bundle.
        (bundle / "approval.pub").write_bytes(b"invalid")
        (bundle / "payload.exe").write_bytes(b"unexpected")
        self.install(digest)
        self.assertEqual({p.name for p in (self.worker / "registry" / digest).iterdir()},
                         {"project.flow.json", "release.json", "approval.json"})
        public = self.worker / "trust" / "release.pub"
        shutil.copyfile(public, self.worker / "trust" / "approval.pub")
        self.execute(digest, success=False)
        self.assertEqual(list((self.worker / "output").iterdir()), [])

    def test_input_completion_and_no_clobber(self):
        digest = self.sign("unicode")
        self.install(digest)
        source = FIXTURES / "unicode" / "international.csv"
        self.call("stage-input", "--config", self.cfg, "--input", source)
        landing = self.worker / "input" / source.name
        landing.write_bytes(b"changed\n")
        self.execute(digest, success=False)
        self.call("stage-input", "--config", self.cfg, "--input", source)
        target = self.worker / "output" / "job" / source.name
        target.parent.mkdir()
        target.write_bytes(b"other owner")
        self.execute(digest, success=False)
        self.assertEqual(target.read_bytes(), b"other owner")
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_invalid_identifiers_and_disallowed_transport(self):
        digest = self.sign()
        self.install(digest)
        for name in ("../other", "com1", "CON", "a:b", "x" * 65):
            self.execute(digest, name, success=False)
        self.assertEqual(list((self.worker / "work").iterdir()), [])
        cfg = json.loads(self.cfg.read_bytes())
        cfg["endpoint"] = "https://localhost"
        self.cfg.write_text(json.dumps(cfg), encoding="utf-8")
        self.execute(digest, success=False)
        cfg["endpoint"] = "http://localhost"
        self.cfg.write_text(json.dumps(cfg), encoding="utf-8")
        self.call("serve", "--config", self.cfg, "--once", success=False)
        cfg["endpoint"] = None
        cfg["shell"] = "unused"
        self.cfg.write_text(json.dumps(cfg), encoding="utf-8")
        self.execute(digest, success=False)
        self.assertEqual(list((self.worker / "output").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
