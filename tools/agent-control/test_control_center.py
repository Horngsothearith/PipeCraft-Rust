"""Tests for PipeCraft Control Center web console, auth/CSRF, and live agent integration."""
from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import control
import control_center


ADMIN_TOKEN = "operator-secret-token-for-control-center-tests"
AGENT_TOKEN = "agent-loopback-token-for-control-center-tests"
DIGEST = "a" * 64
ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "crates" / "pipecraft-agent" / "fixtures"
OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"


def run_cmd(args):
    res = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise AssertionError(f"command failed ({res.returncode}): {args}\n{res.stderr}\n{res.stdout}")
    return res.stdout


class ProductionSessionTests(unittest.TestCase):
    def test_named_only_session_and_rate_limits(self):
        now = 1000
        sessions = control_center.SessionStore(None, clock=lambda: now)
        self.assertFalse(sessions.verify_admin_token(ADMIN_TOKEN))
        for _ in range(20):
            sessions.admit_login("peer")
        with self.assertRaises(control.Error) as rejected:
            sessions.admit_login("peer")
        self.assertEqual(rejected.exception.status, 429)
        sessions.admit_login("different-peer")
        now += 60
        sessions.admit_login("peer")
        sid, csrf = sessions.create("user:alice")
        now += 1800
        self.assertIsNone(sessions.get_session(sid))
        sid, csrf = sessions.create("user:alice")
        for _ in range(31):
            now += 900
            self.assertEqual(sessions.get_session(sid), (csrf, "user:alice"))
        now += 900
        self.assertIsNone(sessions.get_session(sid))

    def test_no_production_demo_or_shared_operator_access(self):
        env = dict(os.environ, PIPECRAFT_PRODUCTION="1")
        for args in (["demo"], ["serve", "--db", "local.db"],
                     ["serve", "--db", "@db", "--cert", "tls.crt", "--key", "tls.key",
                      "--admin-token-file", "shared-token"]):
            result = subprocess.run([sys.executable, "-B", str(Path(control_center.__file__)), *args],
                                    capture_output=True, timeout=10, env=env)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stderr)["error"], "production_console_required")


class ControlCenterTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db_path = self.root / "control.db"
        control_center.ensure_db_initialized(self.db_path)
        self.now = 1_700_000_000.0
        self.ledger = control.Ledger(self.db_path, lease=30, attempts=2, clock=lambda: self.now)
        self.service = control_center.ControlCenterService(self.ledger, allow_dev_tokens=True)
        self.sessions = control_center.SessionStore(
            hashlib.sha256(ADMIN_TOKEN.encode("ascii")).hexdigest(),
            clock=lambda: self.now,
        )
        self.server = control_center.ControlCenterServer(
            ("127.0.0.1", 0), self.service, self.sessions, tls=None
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.ledger.log_sink.invalidate_cache()
        self.service.ledger.log_sink.invalidate_cache()

    def raw_request(self, method, path, body=None, headers=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def login(self):
        status, headers, raw = self.raw_request("POST", "/api/auth/login", {"token": ADMIN_TOKEN})
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertTrue(body["authenticated"])
        cookie_header = headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Strict", cookie_header)
        cookie_pair = cookie_header.split(";", 1)[0]
        return {"Cookie": cookie_pair, "X-PipeCraft-CSRF": body["csrf_token"]}

    def test_static_ui_and_security_headers(self):
        for path, ctype in [
            ("/", "text/html"),
            ("/styles.css", "text/css"),
            ("/app.js", "application/javascript"),
        ]:
            status, headers, data = self.raw_request("GET", path)
            self.assertEqual(status, 200)
            self.assertIn(ctype, headers.get("Content-Type", ""))
            self.assertEqual(headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
            self.assertGreater(len(data), 100)

    def test_auth_csrf_and_non_loopback_tls_requirement(self):
        # Unauthenticated API access must fail closed.
        status, headers, _ = self.raw_request("GET", "/api/overview")
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("Cache-Control"), "no-store")

        # Invalid token rejected.
        status, _, _ = self.raw_request("POST", "/api/auth/login", {"token": "wrong-token-123456789"})
        self.assertEqual(status, 401)

        # Valid login + missing CSRF header must be blocked on POST.
        auth = self.login()
        status, _, body = self.raw_request(
            "POST",
            "/api/runs/enqueue",
            {"run_id": "no-csrf", "digest": DIGEST},
            headers={"Cookie": auth["Cookie"]},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "csrf_required")

        # Logout revokes session cookie.
        status, _, _ = self.raw_request("POST", "/api/auth/logout", {}, headers=auth)
        self.assertEqual(status, 200)
        status, _, _ = self.raw_request("GET", "/api/overview", headers={"Cookie": auth["Cookie"]})
        self.assertEqual(status, 401)

        # Refuses non-loopback HTTP without TLS.
        with self.assertRaisesRegex(control.Error, "tls_required_for_non_loopback"):
            control_center.ControlCenterServer(("0.0.0.0", 0), self.service, self.sessions, tls=None)

    def test_agents_schedules_runs_and_events_api(self):
        auth = self.login()

        # Enroll agent with dev token and confirm fingerprint is never exposed.
        status, _, raw = self.raw_request(
            "POST",
            "/api/agents/allow",
            {
                "agent": "win01",
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "auth": "token",
                "token": AGENT_TOKEN,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"agent": "win01", "enabled": True})

        status, _, raw = self.raw_request("GET", "/api/agents", headers=auth)
        self.assertEqual(status, 200)
        agents = json.loads(raw)["agents"]
        self.assertEqual(len(agents), 1)
        self.assertNotIn("fingerprint", agents[0])

        # Create, pause, and resume a schedule.
        status, _, raw = self.raw_request(
            "POST",
            "/api/schedules",
            {
                "schedule_id": "hourly-orders",
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "digest": DIGEST,
                "binding": "v1",
                "os": "any",
                "every_seconds": 3600,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["enabled"])

        status, _, raw = self.raw_request("POST", "/api/schedules/hourly-orders/pause", {}, headers=auth)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["enabled"])

        status, _, raw = self.raw_request("POST", "/api/schedules/hourly-orders/resume", {}, headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["enabled"])

        # Enqueue and cancel a queued run.
        status, _, raw = self.raw_request(
            "POST",
            "/api/runs/enqueue",
            {
                "run_id": "manual-job-1",
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "digest": DIGEST,
                "binding": "v1",
                "os": "windows",
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["state"], "queued")

        status, _, raw = self.raw_request("POST", "/api/runs/manual-job-1/cancel", {}, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["state"], "cancelled")

        # Inspect run details and audit events.
        status, _, raw = self.raw_request("GET", "/api/runs/manual-job-1", headers=auth)
        self.assertEqual(status, 200)
        detail = json.loads(raw)
        self.assertEqual(detail["run"]["state"], "cancelled")
        self.assertEqual([e["action"] for e in detail["events"]], ["cancelled", "enqueued"])

        # Revoke agent.
        status, _, raw = self.raw_request("POST", "/api/agents/win01/revoke", {}, headers=auth)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["enabled"])

        # Overview summarizes fleet & pools cleanly.
        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertEqual(ov["summary"]["agents_total"], 1)
        self.assertEqual(ov["summary"]["agents_enabled"], 0)
        self.assertEqual(ov["summary"]["runs_by_state"]["cancelled"], 1)

    def test_load_balancer_weight_drain_and_pool_policy_api(self):
        auth = self.login()
        status, _, _ = self.raw_request(
            "POST",
            "/api/agents/allow",
            {
                "agent": "lb-node",
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "auth": "token",
                "token": AGENT_TOKEN,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)

        status, _, raw = self.raw_request(
            "POST", "/api/agents/lb-node/weight", {"weight": 4}, headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"agent": "lb-node", "weight": 4})

        status, _, raw = self.raw_request(
            "POST", "/api/agents/lb-node/drain", {}, headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"agent": "lb-node", "draining": True})

        status, _, raw = self.raw_request(
            "POST",
            "/api/pools/policy",
            {
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "strategy": "weighted",
                "grace_seconds": 8,
                "online_window_seconds": 45,
                "reset_counters": True,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["strategy"], "weighted")

        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertEqual(ov["pools"][0]["strategy"], "weighted")
        self.assertEqual(ov["pools"][0]["grace_seconds"], 8)
        self.assertTrue(ov["agents"][0]["draining"])
        self.assertEqual(ov["agents"][0]["weight"], 4)

        status, _, raw = self.raw_request(
            "POST", "/api/agents/lb-node/undrain", {}, headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"agent": "lb-node", "draining": False})

    def test_jobs_catalog_and_select_job_on_run(self):
        auth = self.login()
        status, _, raw = self.raw_request(
            "POST",
            "/api/jobs",
            {
                "job_id": "order-settlement",
                "name": "Order Settlement",
                "digest": DIGEST,
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "binding": "v2",
                "os": "linux",
                "description": "Paid order export",
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["name"], "Order Settlement")

        # Enqueue a run referencing only job_id + run_id; server fills digest/scope/binding/os.
        status, _, raw = self.raw_request(
            "POST",
            "/api/runs/enqueue",
            {"run_id": "settlement-run-1", "job_id": "order-settlement"},
            headers=auth,
        )
        self.assertEqual(status, 200)
        run = json.loads(raw)
        self.assertEqual(run["digest"], DIGEST)
        self.assertEqual((run["tenant"], run["environment"], run["pool"]), ("acme", "prod", "batch"))
        self.assertEqual((run["binding"], run["os"]), ("v2", "linux"))

        status, _, raw = self.raw_request("GET", "/api/jobs", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(raw)["jobs"]), 1)

        status, _, raw = self.raw_request("POST", "/api/jobs/order-settlement/delete", {}, headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["deleted"])

    def test_unicode_job_metadata_round_trip(self):
        auth = self.login()
        name = "受注集計・ការបញ្ជាទិញ・คำสั่งซื้อ Café 🚀"
        desc = "日本語 / ភាសាខ្មែរ / ภาษาไทย / Résumé naïve 🎉"
        status, headers, raw = self.raw_request(
            "POST",
            "/api/jobs",
            {
                "job_id": "unicode-catalog-job",
                "name": name,
                "digest": DIGEST,
                "tenant": "acme",
                "environment": "prod",
                "pool": "batch",
                "binding": "v1",
                "os": "any",
                "description": desc,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertIn("charset=utf-8", headers.get("Content-Type", "").lower())
        self.assertNotIn(b"\\u", raw)
        self.assertIn(name.encode("utf-8"), raw)
        self.assertIn(desc.encode("utf-8"), raw)
        created = json.loads(raw.decode("utf-8"))
        self.assertEqual(created["name"], name)
        self.assertEqual(created["description"], desc)

        for path in ("/api/jobs", "/api/overview"):
            status, headers, raw = self.raw_request("GET", path, headers=auth)
            self.assertEqual(status, 200)
            self.assertIn("charset=utf-8", headers.get("Content-Type", "").lower())
            self.assertNotIn(b"\\u", raw)
            self.assertIn(name.encode("utf-8"), raw)
            self.assertIn(desc.encode("utf-8"), raw)
            payload = json.loads(raw.decode("utf-8"))
            jobs = [j for j in payload["jobs"] if j["job_id"] == "unicode-catalog-job"]
            self.assertEqual(len(jobs), 1)
            self.assertEqual(jobs[0]["name"], name)
            self.assertEqual(jobs[0]["description"], desc)

    @unittest.skipUnless(os.path.exists(OPENSSL), "openssl CLI not available")
    def test_enroll_agent_with_pem_certificate_and_reject_dev_token_when_disabled(self):
        # Generate a temporary valid self-signed cert via openssl.
        cert_path = self.root / "agent.crt"
        key_path = self.root / "agent.key"
        run_cmd([
            OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-subj", "/CN=lin-prod-01",
        ])
        pem = cert_path.read_text(encoding="ascii")

        # Disable dev tokens on service to test production-only enforcement.
        self.service.allow_dev_tokens = False
        auth = self.login()

        status, _, raw = self.raw_request(
            "POST",
            "/api/agents/allow",
            {"agent": "lin-prod-01", "auth": "token", "token": AGENT_TOKEN},
            headers=auth,
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["error"], "dev_tokens_disabled")

        status, _, raw = self.raw_request(
            "POST",
            "/api/agents/allow",
            {"agent": "lin-prod-01", "auth": "cert", "client_cert_pem": pem},
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"agent": "lin-prod-01", "enabled": True})

    def test_end_to_end_live_native_agent_via_control_center(self):
        agent_bin = os.environ.get("PIPECRAFT_AGENT")
        if not agent_bin:
            self.skipTest("set PIPECRAFT_AGENT to run live native agent integration")

        # Use real wall-clock ledger shared by agent server and Control Center.
        live_db = self.root / "live.db"
        control_center.ensure_db_initialized(live_db)
        live_ledger = control.Ledger(live_db, lease=30, attempts=2)
        agent_server = control.Server(("127.0.0.1", 0), live_ledger, tls=None)
        agent_port = agent_server.server_address[1]
        agent_thread = threading.Thread(target=agent_server.serve_forever, daemon=True)
        agent_thread.start()
        self.addCleanup(lambda: (agent_server.shutdown(), agent_server.server_close(), agent_thread.join(timeout=5)))

        # Point our Control Center service at the live ledger.
        self.service.ledger = live_ledger
        self.service.allow_dev_tokens = True
        auth = self.login()

        # Enroll worker through Control Center API.
        status, _, _ = self.raw_request(
            "POST",
            "/api/agents/allow",
            {
                "agent": "live-node",
                "tenant": "demo",
                "environment": "qa",
                "pool": "default",
                "auth": "token",
                "token": AGENT_TOKEN,
            },
            headers=auth,
        )
        self.assertEqual(status, 200)

        # Initialize native worker, sign/approve orders fixture, stage loopback token.
        node_root = self.root / "worker"
        keys = self.root / "keys"
        keys.mkdir()
        run_cmd([
            agent_bin, "init", "--root", str(node_root), "--agent", "live-node",
            "--endpoint", f"http://127.0.0.1:{agent_port}", "--dev-loopback",
        ])
        cfg = node_root / "agent.json"
        (node_root / "trust" / "token").write_text(AGENT_TOKEN, encoding="ascii")
        run_cmd([agent_bin, "keygen", "--private", str(keys / "rel.key"), "--public", str(node_root / "trust" / "release.pub")])
        run_cmd([agent_bin, "keygen", "--private", str(keys / "app.key"), "--public", str(node_root / "trust" / "approval.pub")])
        packed = json.loads(run_cmd([
            agent_bin, "pack", "--config", str(cfg),
            "--project", str(FIXTURES / "orders" / "project.flow.json"),
            "--key", str(keys / "rel.key"),
        ]))
        digest = packed["digest"]
        run_cmd([agent_bin, "approve", "--config", str(cfg), "--digest", digest, "--key", str(keys / "app.key")])

        # Enqueue run through Control Center API.
        status, _, raw = self.raw_request(
            "POST",
            "/api/runs/enqueue",
            {"run_id": "cc-orders-1", "digest": digest, "binding": "v1", "os": "any"},
            headers=auth,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["state"], "queued")

        # Execute one polling cycle with the real sandboxed native agent.
        run_cmd([agent_bin, "serve", "--config", str(cfg), "--once"])

        # Verify Control Center reflects completed run, registered OS, and audit trail.
        status, _, raw = self.raw_request("GET", "/api/runs/cc-orders-1", headers=auth)
        self.assertEqual(status, 200)
        detail = json.loads(raw)
        self.assertEqual(detail["run"]["state"], "done")
        self.assertEqual(detail["run"]["owner"], "live-node")
        self.assertEqual([e["action"] for e in detail["events"]], ["done", "committing", "claimed", "enqueued"])

        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        self.assertEqual(ov["summary"]["runs_by_state"]["done"], 1)
        expected_os = "windows" if os.name == "nt" else "linux"
        self.assertEqual(ov["agents"][0]["os"], expected_os)

        # Verify live host monitoring metrics reported by the native agent.
        for agent_view in (ov["agents"][0], json.loads(self.raw_request("GET", "/api/agents", headers=auth)[2])["agents"][0]):
            m = agent_view["metrics"]
            self.assertIsNotNone(m, "expected live metrics from native agent")
            self.assertIsInstance(m["cpu_pct"], (int, float))
            self.assertTrue(0.0 <= m["cpu_pct"] <= 100.0)
            self.assertIsInstance(m["ram_used_mb"], int)
            self.assertIsInstance(m["ram_total_mb"], int)
            self.assertTrue(0 <= m["ram_used_mb"] <= m["ram_total_mb"])
            self.assertTrue(0.0 <= m["ram_pct"] <= 100.0)
            self.assertIsInstance(m["cpu_cores"], int)
            self.assertGreaterEqual(m["cpu_cores"], 1)
            self.assertIsInstance(m["updated_at"], int)
            if os.name == "nt":
                self.assertIsNone(m["load_1m"])
            else:
                self.assertIsNotNone(m["load_1m"])

        # Verify byte-for-byte CSV output produced by the native runner.
        out_csv = (node_root / "output" / "cc-orders-1" / "paid-orders.csv").read_bytes()
        self.assertEqual(out_csv, (FIXTURES / "orders" / "expected.csv").read_bytes())


    def test_artifact_registry_lifecycle(self):
        auth = self.login()
        project = json.dumps({"version": 2, "name": "CustomerSync", "steps": [], "links": []})
        digest = hashlib.sha256(project.encode("utf-8")).hexdigest()
        release = json.dumps({
            "record": {
                "runtime": "db-v1",
                "digest": digest,
                "inputs": [],
                "db_bindings": ["test", "test1"],
                "output": "db:test1/customer_receive",
            },
            "signature": "00" * 64,
        })
        approval = json.dumps({
            "record": {
                "digest": digest,
                "scope": {"tenant": "demo", "environment": "qa", "pool": "default", "binding": "v1"},
                "issued": 1,
                "expires": 9999999999,
            },
            "signature": "11" * 64,
        })
        payload = {"name": "CustomerSync", "version": "v1", "project_flow_json": project, "release_json": release, "approval_json": approval}
        status, _, raw = self.raw_request("POST", "/api/artifacts", body=payload, headers=auth)
        self.assertEqual(status, 200, raw)
        art = json.loads(raw)
        self.assertEqual(art["digest"], digest)
        self.assertEqual(art["runtime"], "db-v1")
        self.assertEqual(art["db_bindings"], ["test", "test1"])
        self.assertEqual(art["project_folder"], "customersync")
        self.assertEqual(art["version_folder"], "v1")
        self.assertEqual(art["folder_path"], "customersync/v1")
        self.assertTrue((self.root / "artifacts" / "customersync" / "v1" / "project.flow.json").is_file())
        self.assertTrue(art["has_approval"])

        # Push v2 of CustomerSync and v1 of Orders; confirm distinct project/version folders.
        project_v2 = json.dumps({"version": 2, "name": "CustomerSync (v2)", "steps": [2], "links": []})
        digest_v2 = hashlib.sha256(project_v2.encode("utf-8")).hexdigest()
        release_v2 = json.dumps({
            "record": {"runtime": "db-v1", "digest": digest_v2, "inputs": [], "db_bindings": ["test"], "output": "db:test/t"},
            "signature": "33" * 64,
        })
        status, _, raw = self.raw_request(
            "POST", "/api/artifacts",
            body={"name": "CustomerSync", "version": "v2", "project_flow_json": project_v2, "release_json": release_v2},
            headers=auth,
        )
        self.assertEqual(status, 200, raw)
        art_v2 = json.loads(raw)
        self.assertEqual(art_v2["folder_path"], "customersync/v2")
        self.assertTrue((self.root / "artifacts" / "customersync" / "v2" / "release.json").is_file())

        project_ord = json.dumps({"version": 2, "name": "Orders", "steps": [], "links": []})
        digest_ord = hashlib.sha256(project_ord.encode("utf-8")).hexdigest()
        release_ord = json.dumps({
            "record": {"runtime": "csv-v1", "digest": digest_ord, "inputs": [], "db_bindings": [], "output": "out.csv"},
            "signature": "44" * 64,
        })
        status, _, raw = self.raw_request(
            "POST", "/api/artifacts",
            body={"name": "Orders", "version": "v1", "project_flow_json": project_ord, "release_json": release_ord},
            headers=auth,
        )
        self.assertEqual(status, 200, raw)
        art_ord = json.loads(raw)
        self.assertEqual(art_ord["folder_path"], "orders/v1")
        self.assertTrue((self.root / "artifacts" / "orders" / "v1" / "project.flow.json").is_file())

        # Idempotent re-push succeeds.
        status, _, _ = self.raw_request("POST", "/api/artifacts", body=payload, headers=auth)
        self.assertEqual(status, 200)

        # Conflicting release bytes under the same digest are rejected with 409.
        bad_release = json.dumps({
            "record": {"runtime": "db-v1", "digest": digest, "inputs": [], "db_bindings": ["other"], "output": "x"},
            "signature": "22" * 64,
        })
        status, _, _ = self.raw_request(
            "POST", "/api/artifacts",
            body={**payload, "release_json": bad_release}, headers=auth,
        )
        self.assertEqual(status, 409)

        # Download & overview listing.
        status, _, raw = self.raw_request("GET", f"/api/artifacts/{digest}/project.flow.json", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(raw.decode("utf-8"), project)
        status, _, raw = self.raw_request("GET", f"/api/artifacts/{digest}/release.json", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["record"]["digest"], digest)
        status, _, raw = self.raw_request("GET", f"/api/artifacts/{digest_v2}/release.json", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["record"]["digest"], digest_v2)
        status, _, raw = self.raw_request("GET", "/api/artifacts", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(raw)["artifacts"]), 3)
        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["summary"]["artifacts_total"], 3)

        # Enqueue for db-v1 artifact infers runtime automatically and exposes it on run rows.
        status, _, raw = self.raw_request(
            "POST", "/api/runs/enqueue",
            body={"run_id": "cc-db-auto", "digest": digest},
            headers=auth,
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["runtime"], "db-v1")

        # Invalid explicit runtime rejected.
        status, _, _ = self.raw_request(
            "POST", "/api/runs/enqueue",
            body={"run_id": "cc-bad-rt", "digest": digest, "runtime": "bogus"},
            headers=auth,
        )
        self.assertEqual(status, 400)

        # safe_agent_row exposes parsed runtimes list.
        self.ledger.allow("db-lin", ("demo", "qa", "default"), "token", AGENT_TOKEN.encode("ascii") + b"-db")
        self.ledger.request("db-lin", "token", AGENT_TOKEN.encode("ascii") + b"-db", "POST", "/agents/register", {
            "tenant": "demo", "environment": "qa", "pool": "default",
            "volume": "4" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1",
            "runtimes": ["csv-v1", "db-v1"], "binding": "v1",
        })
        status, _, raw = self.raw_request("GET", "/api/agents", headers=auth)
        self.assertEqual(status, 200)
        by_id = {a["agent"]: a for a in json.loads(raw)["agents"]}
        self.assertEqual(by_id["db-lin"]["runtimes"], ["csv-v1", "db-v1"])

    def test_run_error_message_exposed_in_console_apis(self):
        auth = self.login()
        self.ledger.allow("err-worker", ("demo", "qa", "default"), "token", AGENT_TOKEN.encode("ascii"))
        self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/agents/register", {
            "tenant": "demo", "environment": "qa", "pool": "default",
            "volume": "9" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
        })
        self.raw_request("POST", "/api/runs/enqueue", {"run_id": "ok-run", "digest": DIGEST}, headers=auth)
        self.raw_request("POST", "/api/runs/enqueue", {"run_id": "bad-run", "digest": DIGEST}, headers=auth)

        # Claim and complete ok-run.
        claim1 = self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/runs/claim", {})
        self.assertEqual(claim1["run_id"], "ok-run")
        self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/runs/ok-run/permit", {"attempt": 1})
        self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/runs/ok-run/finish", {"attempt": 1, "state": "done"})

        # Claim and fail bad-run with message.
        claim2 = self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/runs/claim", {})
        self.assertEqual(claim2["run_id"], "bad-run")
        err_text = "Can't open lib 'PostgreSQL Unicode(x64)' : file not found"
        self.ledger.request("err-worker", "token", AGENT_TOKEN.encode("ascii"), "POST", "/runs/bad-run/finish", {
            "attempt": 1, "state": "failed", "code": "validation_error", "message": err_text,
        })

        status, _, raw = self.raw_request("GET", "/api/runs/bad-run", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["run"]["error_message"], err_text)

        status, _, raw = self.raw_request("GET", "/api/runs/ok-run", headers=auth)
        self.assertEqual(status, 200)
        self.assertIsNone(json.loads(raw)["run"]["error_message"])

        for path, key in (("/api/runs", "runs"), ("/api/overview", "recent_runs")):
            status, _, raw = self.raw_request("GET", path, headers=auth)
            self.assertEqual(status, 200)
            by_id = {r["run_id"]: r for r in json.loads(raw)[key]}
            self.assertEqual(by_id["bad-run"]["error_message"], err_text)
            self.assertIsNone(by_id["ok-run"]["error_message"])

    def test_agent_monitoring_metrics_in_agents_and_overview(self):
        auth = self.login()
        tok = AGENT_TOKEN.encode("ascii")
        self.ledger.allow("win-mon", ("demo", "qa", "default"), "token", tok)
        self.ledger.allow("lin-mon", ("demo", "qa", "default"), "token", tok + b"-lin")
        self.ledger.allow("off-mon", ("demo", "qa", "default"), "token", tok + b"-off")
        self.ledger.allow("pend-mon", ("demo", "qa", "default"), "token", tok + b"-pend")

        # Register offline agent earlier, then advance clock past default 30s online window.
        self.ledger.request("off-mon", "token", tok + b"-off", "POST", "/agents/register", {
            "tenant": "demo", "environment": "qa", "pool": "default",
            "volume": "7" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
            "metrics": {"cpu_pct_x10": 990, "ram_used_mb": 15000, "ram_total_mb": 16384, "load_1m_x100": 900, "cpu_cores": 2},
        })
        self.now += 60
        self.ledger.request("win-mon", "token", tok, "POST", "/agents/register", {
            "tenant": "demo", "environment": "qa", "pool": "default",
            "volume": "5" * 32, "os": "windows", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
            "metrics": {"cpu_pct_x10": 200, "ram_used_mb": 4096, "ram_total_mb": 16384, "cpu_cores": 8},
        })
        self.ledger.request("lin-mon", "token", tok + b"-lin", "POST", "/agents/register", {
            "tenant": "demo", "environment": "qa", "pool": "default",
            "volume": "6" * 32, "os": "linux", "arch": "x86_64", "runtime": "csv-v1", "binding": "v1",
            "metrics": {"cpu_pct_x10": 600, "ram_used_mb": 8192, "ram_total_mb": 16384, "load_1m_x100": 145, "cpu_cores": 4},
        })

        status, _, raw = self.raw_request("GET", "/api/agents", headers=auth)
        self.assertEqual(status, 200)
        by_id = {a["agent"]: a for a in json.loads(raw)["agents"]}
        self.assertEqual(
            by_id["win-mon"]["metrics"],
            {
                "cpu_pct": 20.0,
                "ram_used_mb": 4096,
                "ram_total_mb": 16384,
                "ram_pct": 25.0,
                "load_1m": None,
                "cpu_cores": 8,
                "updated_at": int(self.now),
            },
        )
        self.assertEqual(by_id["lin-mon"]["metrics"]["load_1m"], 1.45)
        self.assertEqual(by_id["lin-mon"]["metrics"]["ram_pct"], 50.0)
        self.assertFalse(by_id["off-mon"]["online"])
        self.assertEqual(by_id["off-mon"]["metrics"]["cpu_pct"], 99.0)
        self.assertIsNone(by_id["pend-mon"]["metrics"])

        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        ov = json.loads(raw)
        # Fleet averages/sums include ONLY online agents (win-mon + lin-mon, NOT off-mon).
        self.assertEqual(ov["summary"]["fleet_cpu_pct"], 40.0)
        self.assertEqual(ov["summary"]["fleet_ram_used_mb"], 12288)
        self.assertEqual(ov["summary"]["fleet_ram_total_mb"], 32768)
        self.assertEqual(ov["summary"]["fleet_ram_pct"], 37.5)
        pool_workers = {w["agent"]: w for w in ov["pools"][0]["workers"]}
        self.assertEqual(pool_workers["lin-mon"]["metrics"]["load_1m"], 1.45)
        self.assertIsNone(pool_workers["pend-mon"]["metrics"])

        # Confirm seed_demo_data populates metrics on demo fleet.
        demo_db = self.root / "demo.db"
        control_center.ensure_db_initialized(demo_db)
        demo_ledger = control.Ledger(demo_db)
        control_center.seed_demo_data(demo_ledger, b"demo-seed-agent-token-for-test")
        demo_ov = control_center.ControlCenterService(demo_ledger).overview()
        demo_agents = {a["agent"]: a for a in demo_ov["agents"]}
        self.assertIsNone(demo_agents["win-prod-01"]["metrics"]["load_1m"])
        self.assertEqual(demo_agents["lin-prod-01"]["metrics"]["load_1m"], 2.48)
        self.assertIsNotNone(demo_ov["summary"]["fleet_cpu_pct"])
        self.assertIsNotNone(demo_ov["summary"]["fleet_ram_pct"])

    def test_roles_and_users_crud_and_rbac(self):
        op = self.login()

        # Default roles exist and system roles are immutable.
        status, _, raw = self.raw_request("GET", "/api/roles", headers=op)
        self.assertEqual(status, 200)
        roles = {r["role_id"]: r for r in json.loads(raw)["roles"]}
        self.assertEqual(set(roles.keys()), {"admin", "operator", "developer", "viewer"})
        status, _, raw = self.raw_request("POST", "/api/roles/admin/delete", {}, headers=op)
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["error"], "system_role_immutable")
        status, _, raw = self.raw_request(
            "POST", "/api/roles",
            {"role_id": "viewer", "name": "Hacked", "permissions": ["users:manage"]},
            headers=op,
        )
        self.assertEqual(status, 409)

        # Create, edit, and later delete a custom role.
        status, _, raw = self.raw_request(
            "POST", "/api/roles",
            {
                "role_id": "qa-lead",
                "name": "QA Lead",
                "description": "QA monitoring",
                "permissions": ["overview:read", "studio:sync_read"],
            },
            headers=op,
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["role_id"], "qa-lead")

        # Create developer & viewer users; ensure password_hash never leaks.
        for uname, role_id in (("dev_alice", "developer"), ("view_bob", "viewer")):
            status, _, raw = self.raw_request(
                "POST", "/api/users",
                {
                    "username": uname,
                    "display_name": uname.replace("_", " ").title(),
                    "email": f"{uname}@example.com",
                    "role_id": role_id,
                    "password": "StrongPassword123!",
                    "tenant": "acme",
                    "environment": "staging",
                    "pool": "etl",
                    "binding": "v2",
                },
                headers=op,
            )
            self.assertEqual(status, 200, raw)
            self.assertNotIn(b"password_hash", raw)

        # Assigning custom role prevents deleting it while in use.
        status, _, raw = self.raw_request(
            "POST", "/api/users/view_bob/update", {"role_id": "qa-lead"}, headers=op
        )
        self.assertEqual(status, 200, raw)
        status, _, raw = self.raw_request("POST", "/api/roles/qa-lead/delete", {}, headers=op)
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["error"], "role_in_use")
        self.raw_request("POST", "/api/users/view_bob/update", {"role_id": "viewer"}, headers=op)
        status, _, _ = self.raw_request("POST", "/api/roles/qa-lead/delete", {}, headers=op)
        self.assertEqual(status, 200)

        # Viewer web login & Studio token login.
        status, hdrs, raw = self.raw_request(
            "POST", "/api/auth/login",
            {"username": "view_bob", "password": "StrongPassword123!", "client": "studio"},
        )
        self.assertEqual(status, 200, raw)
        bob_body = json.loads(raw)
        bob_cookie = {"Cookie": hdrs["Set-Cookie"].split(";", 1)[0], "X-PipeCraft-CSRF": bob_body["csrf_token"]}
        bob_bearer = {"Authorization": f"Bearer {bob_body['access_token']}"}
        self.assertTrue(bob_body["access_token"].startswith("pcu_"))

        # Viewer can read overview and studio config, cannot write or manage users.
        self.assertEqual(self.raw_request("GET", "/api/overview", headers=bob_cookie)[0], 200)
        self.assertEqual(self.raw_request("GET", "/api/studio/config", headers=bob_bearer)[0], 200)
        self.assertEqual(self.raw_request("GET", "/api/users", headers=bob_cookie)[0], 403)
        self.assertEqual(
            self.raw_request("POST", "/api/runs/enqueue", {"run_id": "no-perm", "digest": DIGEST}, headers=bob_cookie)[0],
            403,
        )
        self.assertEqual(
            self.raw_request("POST", "/api/studio/config", {"scope": "personal", "config": {}}, headers=bob_bearer)[0],
            403,
        )

        # Developer can push artifacts, register jobs, enqueue runs, and sync config,
        # but cannot manage agents or users.
        status, _, raw = self.raw_request(
            "POST", "/api/auth/login",
            {"username": "dev_alice", "password": "StrongPassword123!", "client": "studio"},
        )
        self.assertEqual(status, 200, raw)
        alice_body = json.loads(raw)
        alice_bearer = {"Authorization": f"Bearer {alice_body['access_token']}"}
        self.assertEqual(self.raw_request("GET", "/api/auth/me", headers=alice_bearer)[0], 200)
        self.assertEqual(self.raw_request("GET", "/api/users", headers=alice_bearer)[0], 403)
        self.assertEqual(
            self.raw_request("POST", "/api/agents/allow", {"agent": "x1", "auth": "token", "token": AGENT_TOKEN}, headers=alice_bearer)[0],
            403,
        )
        self.assertEqual(
            self.raw_request("POST", "/api/jobs", {"job_id": "dev-job", "name": "Dev Job", "digest": DIGEST}, headers=alice_bearer)[0],
            200,
        )
        self.assertEqual(
            self.raw_request("POST", "/api/runs/enqueue", {"run_id": "dev-run", "job_id": "dev-job"}, headers=alice_bearer)[0],
            200,
        )
        self.assertEqual(
            self.raw_request("POST", "/api/studio/config", {"scope": "personal", "config": {"preferences": {"dark_mode": True}}}, headers=alice_bearer)[0],
            200,
        )

        # Resetting password immediately revokes both Studio bearer token and cookie sessions.
        status, hdrs2, raw2 = self.raw_request(
            "POST", "/api/auth/login", {"username": "view_bob", "password": "StrongPassword123!"}
        )
        self.assertEqual(status, 200)
        bob_cookie2 = {"Cookie": hdrs2["Set-Cookie"].split(";", 1)[0]}
        status, _, _ = self.raw_request(
            "POST", "/api/users/view_bob/password", {"password": "NewPassword456!"}, headers=op
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.raw_request("GET", "/api/auth/me", headers=bob_bearer)[0], 401)
        self.assertEqual(self.raw_request("GET", "/api/overview", headers=bob_cookie2)[0], 401)

        # Disabling user revokes active bearer token.
        status, _, _ = self.raw_request(
            "POST", "/api/users/dev_alice/update", {"enabled": False}, headers=op
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.raw_request("GET", "/api/auth/me", headers=alice_bearer)[0], 401)

        # Studio logout revokes issued bearer token.
        self.raw_request("POST", "/api/users/dev_alice/update", {"enabled": True}, headers=op)
        status, _, raw = self.raw_request(
            "POST", "/api/auth/login",
            {"username": "dev_alice", "password": "StrongPassword123!", "client": "studio"},
        )
        alice_tok2 = {"Authorization": f"Bearer {json.loads(raw)['access_token']}"}
        self.assertEqual(self.raw_request("POST", "/api/auth/logout", {}, headers=alice_tok2)[0], 200)
        self.assertEqual(self.raw_request("GET", "/api/auth/me", headers=alice_tok2)[0], 401)

    def test_password_policy_metadata_and_production_minimum(self):
        # Default (non-production) mode reports minimum 8 everywhere and enforces it.
        status, _, raw = self.raw_request("GET", "/api/auth/session")
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["password_min_length"], 8)

        status, hdrs, raw = self.raw_request("POST", "/api/auth/login", {"token": ADMIN_TOKEN})
        self.assertEqual(status, 200, raw)
        login_body = json.loads(raw)
        self.assertEqual(login_body["password_min_length"], 8)
        op = {
            "Cookie": hdrs["Set-Cookie"].split(";", 1)[0],
            "X-PipeCraft-CSRF": login_body["csrf_token"],
        }

        for endpoint in ("/api/auth/session", "/api/auth/me", "/api/users"):
            status, _, raw = self.raw_request("GET", endpoint, headers=op)
            self.assertEqual(status, 200, raw)
            self.assertEqual(json.loads(raw)["password_min_length"], 8)

        status, _, raw = self.raw_request(
            "POST", "/api/users",
            {"username": "dev_short", "role_id": "developer", "password": "a" * 7},
            headers=op,
        )
        self.assertEqual(status, 400, raw)
        self.assertEqual(json.loads(raw), {"error": "invalid_password", "password_min_length": 8})

        status, _, raw = self.raw_request(
            "POST", "/api/users",
            {"username": "dev_eight", "role_id": "developer", "password": "a" * 8},
            headers=op,
        )
        self.assertEqual(status, 200, raw)

        # Production mode reports minimum 14 everywhere and enforces it on create and reset.
        with mock.patch.dict(os.environ, {"PIPECRAFT_PRODUCTION": "1"}):
            for endpoint in ("/api/auth/session", "/api/auth/me", "/api/users"):
                status, _, raw = self.raw_request("GET", endpoint, headers=op)
                self.assertEqual(status, 200, raw)
                self.assertEqual(json.loads(raw)["password_min_length"], 14)

            status, _, raw = self.raw_request(
                "POST", "/api/users",
                {"username": "prod_short", "role_id": "developer", "password": "b" * 13},
                headers=op,
            )
            self.assertEqual(status, 400, raw)
            self.assertEqual(json.loads(raw), {"error": "invalid_password", "password_min_length": 14})

            status, _, raw = self.raw_request(
                "POST", "/api/users",
                {"username": "prod_ok", "role_id": "developer", "password": "b" * 14},
                headers=op,
            )
            self.assertEqual(status, 200, raw)

            status, _, raw = self.raw_request(
                "POST", "/api/users/prod_ok/password",
                {"password": "c" * 13},
                headers=op,
            )
            self.assertEqual(status, 400, raw)
            self.assertEqual(json.loads(raw), {"error": "invalid_password", "password_min_length": 14})

            status, _, raw = self.raw_request(
                "POST", "/api/users/prod_ok/password",
                {"password": "c" * 14},
                headers=op,
            )
            self.assertEqual(status, 200, raw)

    def test_studio_config_sync_shared_personal_merge_and_secret_rejection(self):
        op = self.login()
        self.raw_request(
            "POST", "/api/users",
            {
                "username": "sync_dev",
                "display_name": "Sync Dev",
                "role_id": "developer",
                "password": "StrongPassword123!",
                "tenant": "acme",
                "environment": "dev",
                "pool": "sand",
                "binding": "v1",
            },
            headers=op,
        )
        status, _, raw = self.raw_request(
            "POST", "/api/auth/login",
            {"username": "sync_dev", "password": "StrongPassword123!", "client": "studio"},
        )
        self.assertEqual(status, 200)
        dev = {"Authorization": f"Bearer {json.loads(raw)['access_token']}"}

        # Reject secrets inside synced DB connection profiles.
        for secret_key in ("password", "plain_password", "protectedPassword", "protected_password"):
            status, _, raw = self.raw_request(
                "POST", "/api/studio/config",
                {
                    "scope": "shared",
                    "config": {
                        "connections": [{
                            "name": "bad_pg",
                            "provider": "PostgreSQL",
                            "host": "db.internal",
                            secret_key: "top-secret",
                        }]
                    },
                },
                headers=op,
            )
            self.assertEqual(status, 400, secret_key)
            self.assertEqual(json.loads(raw)["error"], "secrets_not_allowed")

        # Save shared config (v1).
        status, _, raw = self.raw_request(
            "POST", "/api/studio/config",
            {
                "scope": "shared",
                "base_version": 0,
                "config": {
                    "publish_defaults": {
                        "tenant": "acme",
                        "environment": "staging",
                        "pool": "batch",
                        "binding": "v2",
                        "os": "linux",
                        "ttl_days": 14,
                    },
                    "contexts": {"team": "env=staging\n", "common": "tz=UTC\n"},
                    "connections": [{
                        "name": "warehouse",
                        "provider": "PostgreSQL",
                        "host": "shared-db.internal",
                        "port": "5432",
                        "database": "dw",
                        "username": "etl",
                        "password_env": "DW_PW",
                        "use_tls": True,
                        "integrated_auth": False,
                    }],
                    "preferences": {"dark_mode": False, "favorites": ["map"]},
                },
            },
            headers=op,
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["shared"]["version"], 1)

        # Optimistic concurrency conflict rejected.
        status, _, raw = self.raw_request(
            "POST", "/api/studio/config",
            {"scope": "shared", "base_version": 0, "config": {}},
            headers=op,
        )
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["error"], "config_version_conflict")

        # User pushes personal overlay.
        status, _, raw = self.raw_request(
            "POST", "/api/studio/config",
            {
                "scope": "personal",
                "base_version": 0,
                "config": {
                    "publish_defaults": {"environment": "qa", "ttl_days": 7},
                    "contexts": {"team": "env=qa\n", "mine": "owner=sync_dev\n"},
                    "connections": [{
                        "name": "warehouse",
                        "provider": "PostgreSQL",
                        "host": "localhost",
                        "port": "5433",
                        "database": "dw_local",
                        "username": "dev",
                        "use_tls": False,
                        "integrated_auth": False,
                    }],
                    "preferences": {"dark_mode": True},
                },
            },
            headers=dev,
        )
        self.assertEqual(status, 200, raw)
        snap = json.loads(raw)
        self.assertEqual(snap["shared"]["version"], 1)
        self.assertEqual(snap["personal"]["version"], 1)
        eff = snap["effective"]
        self.assertEqual(eff["publish_defaults"]["tenant"], "acme")
        self.assertEqual(eff["publish_defaults"]["environment"], "qa")
        self.assertEqual(eff["publish_defaults"]["pool"], "batch")
        self.assertEqual(eff["publish_defaults"]["ttl_days"], 7)
        self.assertEqual(eff["contexts"], {"team": "env=qa\n", "common": "tz=UTC\n", "mine": "owner=sync_dev\n"})
        self.assertEqual(len(eff["connections"]), 1)
        self.assertEqual(eff["connections"][0]["host"], "localhost")
        self.assertEqual(eff["preferences"]["dark_mode"], True)
        self.assertEqual(eff["preferences"]["favorites"], ["map"])

    def test_database_logging_default_sqlite_captures_everything_and_redacts_secrets(self):
        # Failed login + successful login + denied 401/403 + operations + error message.
        status, _, _ = self.raw_request("POST", "/api/auth/login", {"token": "wrong-super-secret-token"})
        self.assertEqual(status, 401)
        status, _, _ = self.raw_request("GET", "/api/overview")
        self.assertEqual(status, 401)

        op = self.login()
        status, _, _ = self.raw_request(
            "POST", "/api/jobs",
            {"job_id": "log-job", "name": "Log Job", "digest": DIGEST},
            headers=op,
        )
        self.assertEqual(status, 200)
        status, _, _ = self.raw_request(
            "POST", "/api/users",
            {
                "username": "log_user",
                "role_id": "viewer",
                "password": "TopSecretUserPw99!",
            },
            headers=op,
        )
        self.assertEqual(status, 200)
        status, _, raw = self.raw_request(
            "POST", "/api/auth/login",
            {"username": "log_user", "password": "TopSecretUserPw99!", "client": "studio"},
        )
        self.assertEqual(status, 200)
        user_tok = json.loads(raw)["access_token"]
        self.raw_request("POST", "/api/runs/enqueue", {"run_id": "x", "digest": DIGEST}, headers={"Authorization": f"Bearer {user_tok}"})
        self.raw_request("POST", "/api/auth/logout", {}, headers=op)

        op2 = self.login()
        status, _, raw = self.raw_request("GET", "/api/logs?limit=200", headers=op2)
        self.assertEqual(status, 200, raw)
        payload = json.loads(raw)
        self.assertEqual(payload["backend"], "sqlite")
        self.assertFalse(payload["fallback_used"])
        actions = {row["action"] for row in payload["logs"]}
        for expected in ("login_failed", "login_success", "auth_denied", "job_registered", "user_created", "logout"):
            self.assertIn(expected, actions, expected)
        dump = raw.decode("utf-8")
        for secret in (ADMIN_TOKEN, "wrong-super-secret-token", "TopSecretUserPw99!", user_tok, op["X-PipeCraft-CSRF"]):
            self.assertNotIn(secret, dump)

    def test_database_logging_admin_rbac(self):
        op = self.login()
        for uname, role_id in (
            ("admin_u", "admin"),
            ("oper_u", "operator"),
            ("dev_u", "developer"),
            ("view_u", "viewer"),
        ):
            status, _, _ = self.raw_request(
                "POST", "/api/users",
                {"username": uname, "role_id": role_id, "password": "StrongPassword123!"},
                headers=op,
            )
            self.assertEqual(status, 200)

        def bearer(uname):
            s, _, r = self.raw_request(
                "POST", "/api/auth/login",
                {"username": uname, "password": "StrongPassword123!", "client": "studio"},
            )
            self.assertEqual(s, 200)
            return {"Authorization": f"Bearer {json.loads(r)['access_token']}"}

        # Admin role user can read and configure database logging.
        adm = bearer("admin_u")
        self.assertEqual(self.raw_request("GET", "/api/logging/config", headers=adm)[0], 200)
        self.assertEqual(self.raw_request("POST", "/api/logging/test", {"config": {"backend": "sqlite"}}, headers=adm)[0], 200)

        # Operator, developer, and viewer are denied (403).
        for uname in ("oper_u", "dev_u", "view_u"):
            hdr = bearer(uname)
            self.assertEqual(self.raw_request("GET", "/api/logging/config", headers=hdr)[0], 403, uname)
            self.assertEqual(self.raw_request("POST", "/api/logging/config", {"config": {"backend": "sqlite"}}, headers=hdr)[0], 403, uname)
            self.assertEqual(self.raw_request("POST", "/api/logging/test", {"config": {"backend": "sqlite"}}, headers=hdr)[0], 403, uname)
            self.assertEqual(self.raw_request("POST", "/api/logging/migrate", {}, headers=hdr)[0], 403, uname)
            self.assertEqual(self.raw_request("POST", "/api/logging/purge", {"retention_days": 90}, headers=hdr)[0], 403, uname)
            # All roles with overview:read can still read logs.
            self.assertEqual(self.raw_request("GET", "/api/logs", headers=hdr)[0], 200, uname)

    def test_database_logging_switch_to_custom_db_migrate_and_purge(self):
        op = self.login()
        custom_path = str(self.root / "external_logs.db")

        # Test connection before saving.
        status, _, raw = self.raw_request(
            "POST", "/api/logging/test",
            {"config": {"backend": "sqlite", "sqlite_path": custom_path, "table": "ext_activity"}},
            headers=op,
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])

        # Seed a legacy old event in control.db.
        with self.ledger.transaction() as (db, now):
            db.execute(
                "INSERT INTO events(at,action,run_id,agent,attempt,schedule_id) VALUES(?,?,?,?,?,?)",
                (int(time.time()) - 120 * 86400, "allowed", None, "old-agent", None, None),
            )

        # Save switch to custom SQLite DB with migrate_existing=True.
        status, _, raw = self.raw_request(
            "POST", "/api/logging/config",
            {
                "base_version": 0,
                "migrate_existing": True,
                "config": {
                    "backend": "sqlite",
                    "sqlite_path": custom_path,
                    "table": "ext_activity",
                    "auto_create_table": True,
                    "fallback_to_local": True,
                },
            },
            headers=op,
        )
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        self.assertEqual(saved["version"], 1)
        self.assertFalse(saved["config"]["uses_builtin_ledger"])
        self.assertGreater(saved["migration"]["migrated"], 0)
        self.addCleanup(self.ledger.log_sink.invalidate_cache)

        # Optimistic concurrency conflict rejected.
        status, _, raw = self.raw_request(
            "POST", "/api/logging/config",
            {"base_version": 0, "config": {"backend": "sqlite"}},
            headers=op,
        )
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["error"], "config_version_conflict")

        # Subsequent action writes directly to the new DB.
        status, _, _ = self.raw_request(
            "POST", "/api/jobs",
            {"job_id": "after-switch", "name": "After Switch", "digest": DIGEST},
            headers=op,
        )
        self.assertEqual(status, 200)
        status, _, raw = self.raw_request("GET", "/api/logs?action=job_registered", headers=op)
        self.assertEqual(status, 200)
        logs = json.loads(raw)["logs"]
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["resource"], None)

        # Purge removes the 120-day-old migrated legacy row.
        status, _, raw = self.raw_request("POST", "/api/logging/purge", {"retention_days": 30}, headers=op)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(json.loads(raw)["deleted"], 1)

        # Overview includes non-secret logging summary only.
        status, _, raw = self.raw_request("GET", "/api/overview", headers=op)
        self.assertEqual(status, 200)
        ov_log = json.loads(raw)["logging"]
        self.assertEqual(ov_log["backend"], "sqlite")
        self.assertTrue(ov_log["healthy"])
        self.assertNotIn("sqlite_path", ov_log)
        self.assertNotIn("host", ov_log)

    def test_database_logging_external_failure_fallback_and_password_guards(self):
        from unittest import mock
        import log_store

        op = self.login()
        # Unreachable external DB rejected on save when test_before_save=True.
        with mock.patch.object(
            log_store, "test_connection",
            return_value={"ok": False, "error": "log_db_connection_failed", "detail": "connection refused"},
        ):
            status, _, raw = self.raw_request(
                "POST", "/api/logging/config",
                {
                    "base_version": 0,
                    "test_before_save": True,
                    "config": {
                        "backend": "postgresql",
                        "host": "127.0.0.1",
                        "port": 1,
                        "database": "nodb",
                        "username": "u",
                        "password": "my-pg-password",
                    },
                },
                headers=op,
            )
            self.assertEqual(status, 400)
            self.assertEqual(json.loads(raw)["error"], "log_db_connection_failed")

        # Save external DB config with password (skipping live test to simulate outage after save).
        status, _, raw = self.raw_request(
            "POST", "/api/logging/config",
            {
                "base_version": 0,
                "test_before_save": False,
                "config": {
                    "backend": "postgresql",
                    "host": "db-a.invalid",
                    "port": 5432,
                    "database": "logs",
                    "username": "u",
                    "password": "SecretHostAPassword!",
                    "fallback_to_local": True,
                },
            },
            headers=op,
        )
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        self.assertTrue(saved["config"]["has_password"])
        self.assertNotIn(b"SecretHostAPassword!", raw)
        self.addCleanup(self.ledger.log_sink.invalidate_cache)

        # Partial edit on same host preserves stored password.
        with mock.patch.object(log_store, "test_connection", return_value={"ok": True, "latency_ms": 1, "driver": "psycopg", "server_version": "PG", "table_exists": True, "target_label": "x"}) as mocked_test:
            status, _, _ = self.raw_request(
                "POST", "/api/logging/test",
                {"config": {"backend": "postgresql", "host": "db-a.invalid", "port": 5432, "database": "logs", "username": "u"}},
                headers=op,
            )
            self.assertEqual(status, 200)
            self.assertEqual(mocked_test.call_args.args[1], "SecretHostAPassword!")

            # Testing a DIFFERENT host must NOT reuse stored password.
            status, _, _ = self.raw_request(
                "POST", "/api/logging/test",
                {"config": {"backend": "postgresql", "host": "attacker.invalid", "port": 5432, "database": "logs", "username": "u"}},
                headers=op,
            )
            self.assertEqual(status, 200)
            self.assertEqual(mocked_test.call_args.args[1], "")

        # Runtime write failure falls back to local SQLite and increments fallback_count.
        with mock.patch.object(log_store, "_open_connection", side_effect=RuntimeError("db down")):
            self.raw_request("POST", "/api/jobs", {"job_id": "fb-job", "name": "FB", "digest": DIGEST}, headers=op)
            st = self.ledger.log_sink.status()
            self.assertFalse(st["healthy"])
            self.assertGreater(st["fallback_count"], 0)
            status, _, raw = self.raw_request("GET", "/api/logs?action=job_registered", headers=op)
            self.assertEqual(status, 200)
            body = json.loads(raw)
            self.assertTrue(body["fallback_used"])
            self.assertGreaterEqual(body["total"], 1)

        # Switching back to built-in SQLite clears stored secret and succeeds without external DB.
        status, _, raw = self.raw_request(
            "POST", "/api/logging/config",
            {"base_version": 1, "config": {"backend": "sqlite", "clear_password": True}},
            headers=op,
        )
        self.assertEqual(status, 200, raw)
        reverted = json.loads(raw)
        self.assertFalse(reverted["config"]["has_password"])
        self.assertTrue(reverted["config"]["uses_builtin_ledger"])

    def test_database_logging_polling_toggle(self):
        op = self.login()
        self.raw_request("GET", "/api/overview", headers=op)
        _, _, raw = self.raw_request("GET", "/api/logs?action=http_request", headers=op)
        self.assertFalse(any(r["path"] == "/api/overview" for r in json.loads(raw)["logs"]))

        status, _, _ = self.raw_request(
            "POST", "/api/logging/config",
            {"base_version": 0, "config": {"backend": "sqlite", "log_read_polls": True}},
            headers=op,
        )
        self.assertEqual(status, 200)
        self.raw_request("GET", "/api/overview", headers=op)
        _, _, raw = self.raw_request("GET", "/api/logs?action=http_request", headers=op)
        self.assertTrue(any(r["path"] == "/api/overview" for r in json.loads(raw)["logs"]))

    def test_private_only_authority_and_release_revoke_return_404_on_sqlite(self):
        self.assertEqual(self.raw_request("GET", "/api/authority")[0], 401)
        op = self.login()
        self.assertEqual(self.raw_request("GET", "/api/authority", headers=op)[0], 404)
        self.assertEqual(
            self.raw_request(
                "POST",
                "/api/releases/revoke",
                {"tenant": "demo", "environment": "qa", "pool": "default", "binding": "v1", "release_id": "r1"},
                headers={"Cookie": op["Cookie"]},
            )[0],
            403,
        )
        self.assertEqual(
            self.raw_request(
                "POST",
                "/api/releases/revoke",
                {"tenant": "demo", "environment": "qa", "pool": "default", "binding": "v1", "release_id": "r1"},
                headers=op,
            )[0],
            404,
        )

    def test_audit_stdout_and_file_redaction(self):
        import io
        from unittest import mock

        audit_file = self.root / "audit.jsonl"
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {"PIPECRAFT_AUDIT_STDOUT": "1", "PIPECRAFT_AUDIT_LOG": str(audit_file)}):
            with mock.patch("sys.stderr", stderr_buf):
                control.emit_audit_event(
                    "control",
                    "failed",
                    at=1700000000,
                    level="error",
                    run_id="run-1",
                    agent="node-1",
                    actor="alice",
                    actor_role="operator",
                    digest=DIGEST,
                    role="agent",
                    binding="v1",
                    status=500,
                    error_code="invalid_token",
                    password="SuperSecretPassword!",
                    token="pcu_secret_token",
                    cookie="pipecraft_cc_session=abc",
                    csrf_token="csrf123",
                    dsn="postgresql://user:pw@db/prod",
                    sql="SELECT * FROM users",
                )
                control.emit_audit_event(
                    "console",
                    "login_failed",
                    actor="password=leaked",
                    error_code="invalid_credentials",
                )
                self.raw_request("POST", "/api/auth/login", {"token": "wrong-audit-secret-token"})
                op = self.login()
                self.raw_request(
                    "POST", "/api/jobs",
                    {"job_id": "audit-job", "name": "Audit Job", "digest": DIGEST},
                    headers=op,
                )

        raw_stderr = stderr_buf.getvalue()
        raw_file = audit_file.read_text(encoding="utf-8")
        self.assertEqual(raw_stderr, raw_file)
        records = [json.loads(line) for line in raw_stderr.splitlines()]
        self.assertGreaterEqual(len(records), 4)
        first = records[0]
        self.assertEqual(first["audit"], True)
        self.assertEqual(first["component"], "control")
        self.assertEqual(first["action"], "failed")
        self.assertEqual(first["level"], "error")
        self.assertEqual(first["run_id"], "run-1")
        self.assertEqual(first["error_code"], "invalid_token")
        self.assertNotIn("actor", records[1])
        for secret in (
            "SuperSecretPassword!",
            "pcu_secret_token",
            "pipecraft_cc_session",
            "csrf123",
            "postgresql://",
            "SELECT * FROM users",
            "wrong-audit-secret-token",
            ADMIN_TOKEN,
            op["X-PipeCraft-CSRF"],
            "password=leaked",
        ):
            self.assertNotIn(secret, raw_stderr)
            self.assertNotIn(secret, raw_file)

    def test_readiness_http_server_and_cert_cache(self):
        from unittest import mock

        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            res = mock.Mock()
            res.returncode = 0
            return res

        fake_now = [100.0]
        cert_file = self.root / "server.pem"
        cert_file.write_text("dummy", encoding="ascii")
        cache = control.CertExpiryCache(cert_file, ttl_seconds=5.0, clock=lambda: fake_now[0])
        with mock.patch("control.subprocess.run", side_effect=fake_run):
            self.assertTrue(cache.is_valid())
            fake_now[0] += 2.0
            self.assertTrue(cache.is_valid())
            self.assertEqual(len(calls), 1)
            fake_now[0] += 4.0
            self.assertTrue(cache.is_valid())
            self.assertEqual(len(calls), 2)
            os.utime(cert_file, ns=(cert_file.stat().st_atime_ns, cert_file.stat().st_mtime_ns + 1_000_000_000))
            self.assertTrue(cache.is_valid())
            self.assertEqual(len(calls), 3)

        server = control.ReadinessServer(("127.0.0.1", 0), self.ledger, cert_path=None)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/ready")
            resp = conn.getresponse()
            body = resp.read()
            hdrs = dict(resp.getheaders())
            conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(body), {"ready": True})
            self.assertEqual(hdrs.get("Cache-Control"), "no-store")
            self.assertEqual(hdrs.get("Connection"), "close")

            for method, path, expected in (("GET", "/other", 404), ("GET", "/ready?x=1", 404), ("POST", "/ready", 405)):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(method, path)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, expected)

            with mock.patch.object(self.ledger, "transaction", side_effect=control.Error(503, "dispatch_held")):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/ready")
                resp = conn.getresponse()
                body = resp.read()
                conn.close()
                self.assertEqual(resp.status, 503)
                self.assertEqual(json.loads(body), {"ready": False})
                self.assertNotIn(b"dispatch_held", body)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_production_and_registry_health_prometheus_export(self):
        import importlib.util
        import io
        from unittest import mock

        def load_script(name):
            path = ROOT / "deploy" / "agent" / "docker" / f"{name}.py"
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        prod_health = load_script("production_health")
        sample = {
            "ready": True,
            "role": "api",
            "tls_expires_within_30d": False,
            "dispatch_held": False,
            "restore_pending": True,
            "queue_age_s": 12,
            "due": 3,
            "overdue_leases": 0,
            "online_workers": 2,
            "committing": 1,
            "oldest_grant_s": 4,
            "approvals_expiring_within_7d": 1,
        }
        prom = prod_health.format_prometheus(sample)
        self.assertIn("# TYPE pipecraft_ready gauge", prom)
        self.assertIn('pipecraft_ready{role="api"} 1', prom)
        self.assertIn('pipecraft_dispatch_held{role="api"} 0', prom)
        self.assertIn('pipecraft_restore_pending{role="api"} 1', prom)
        self.assertIn('pipecraft_workers_online{role="api"} 2', prom)

        buf = io.StringIO()
        with mock.patch.object(prod_health, "check", return_value=sample), mock.patch("sys.stdout", buf):
            self.assertEqual(prod_health.main(["api", "--prometheus"]), 0)
        self.assertIn('pipecraft_runs_due{role="api"} 3', buf.getvalue())

        buf = io.StringIO()
        with mock.patch.object(prod_health, "check", side_effect=RuntimeError("secret")), mock.patch("sys.stdout", buf):
            self.assertEqual(prod_health.main(["console", "--prometheus"]), 1)
        self.assertEqual(buf.getvalue(), '# TYPE pipecraft_ready gauge\npipecraft_ready{role="console"} 0\n')

        reg_health = load_script("registry_health")
        if os.path.exists(OPENSSL):
            import private_registry as pr
            cert_path = self.root / "reg.pem"
            key_path = self.root / "reg.key"
            run_cmd([
                OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", "60", "-subj", "/CN=reg-test",
            ])
            reg_dir = self.root / "reg-health"
            reg = pr.Registry(reg_dir).init()
            with mock.patch("shutil.which", return_value=OPENSSL):
                data = reg_health.check(root=reg_dir, cert=cert_path, check_socket=False)
            self.assertTrue(data["ready"])
            self.assertTrue(data["integrity_ok"])
            self.assertFalse(data["tls_expires_within_30d"])
            rprom = reg_health.format_prometheus(data)
            self.assertIn("# TYPE pipecraft_registry_ready gauge", rprom)
            self.assertIn("pipecraft_registry_ready 1", rprom)
            self.assertIn("pipecraft_registry_integrity_ok 1", rprom)

            reg.allow("bad-tok", "ci", ("demo", "qa", "default"), "token", b"1234567890abcdef")
            with mock.patch("shutil.which", return_value=OPENSSL):
                with self.assertRaises(RuntimeError):
                    reg_health.check(root=reg_dir, cert=cert_path, check_socket=False)
        else:
            rprom = reg_health.format_prometheus({"ready": False})
            self.assertEqual(rprom, "# TYPE pipecraft_registry_ready gauge\npipecraft_registry_ready 0\n")


if __name__ == "__main__":
    unittest.main()
