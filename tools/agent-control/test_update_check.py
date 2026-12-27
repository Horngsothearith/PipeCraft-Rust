"""Tests for PipeCraft Control Center release update checker and API integration."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from unittest import mock

try:
    import tomllib
except ImportError:
    tomllib = None

import control
import control_center
import log_store
import update_check


ADMIN_TOKEN = "operator-secret-token-for-update-check-tests"
ROOT = Path(__file__).resolve().parents[2]
SHA_A = "A" * 64
SHA_B = "b" * 64


class _SyntheticFeedHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self.server.request_count += 1
        self.server.last_user_agent = self.headers.get("User-Agent")
        mode = self.server.mode
        if mode == "error500":
            data = b'{"message":"boom"}'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if mode == "timeout":
            time.sleep(self.server.delay_seconds)
        data = json.dumps(self.server.payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _start_feed_server(payload):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SyntheticFeedHandler)
    server.payload = payload
    server.mode = "ok"
    server.delay_seconds = 0.0
    server.request_count = 0
    server.last_user_agent = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class SemverAndVersionTests(unittest.TestCase):
    def test_default_version_matches_cargo_toml(self):
        cargo_text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            cargo_version = tomllib.loads(cargo_text)["workspace"]["package"]["version"]
        else:
            match = re.search(
                r"(?ms)^\[workspace\.package\]\s.*?^version\s*=\s*\"([^\"]+)\"",
                cargo_text,
            )
            self.assertIsNotNone(match)
            cargo_version = match.group(1)
        self.assertEqual(update_check.DEFAULT_VERSION, cargo_version)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PIPECRAFT_VERSION", None)
            self.assertEqual(update_check.resolve_current_version(), cargo_version)

    def test_resolve_current_version_env_override(self):
        with mock.patch.dict(os.environ, {"PIPECRAFT_VERSION": " v0.3.4 "}):
            self.assertEqual(update_check.resolve_current_version(), "0.3.4")
        with mock.patch.dict(os.environ, {"PIPECRAFT_VERSION": "not-a-semver"}):
            self.assertEqual(update_check.resolve_current_version(), update_check.DEFAULT_VERSION)

    def test_semver_ordering_and_precedence(self):
        ordered = [
            "0.1.0-alpha",
            "0.1.0-alpha.1",
            "0.1.0-alpha.beta",
            "0.1.0-beta",
            "0.1.0-beta.2",
            "0.1.0-beta.11",
            "0.1.0-rc.1",
            "0.1.0",
            "0.2.0",
            "0.10.0",
        ]
        for i in range(len(ordered) - 1):
            low, high = ordered[i], ordered[i + 1]
            self.assertEqual(update_check.compare_semver(low, high), -1, f"{low} < {high}")
            self.assertEqual(update_check.compare_semver(high, low), 1, f"{high} > {low}")
            self.assertTrue(update_check.is_newer_version(low, high))
            self.assertFalse(update_check.is_newer_version(high, low))

        # Build metadata and leading v/V are ignored for precedence.
        self.assertEqual(update_check.compare_semver("v0.2.0+build.1", "V0.2.0+build.99"), 0)
        self.assertFalse(update_check.is_newer_version("0.2.0+a", "v0.2.0+b"))
        self.assertEqual(update_check.parse_semver("v1.2.3-rc.1+sha.abc"), (1, 2, 3, ("rc", "1")))

    def test_invalid_semver_strings_rejected(self):
        invalid = [
            "",
            "latest",
            "1.2",
            "1.2.3.4",
            "vv1.0.0",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-01",
            "1.2.3-",
            "1.2.3+",
            "1.2.3-alpha..1",
            "1.2.3\n0",
            None,
            123,
        ]
        for raw in invalid:
            with self.assertRaises(ValueError, msg=f"should reject {raw!r}"):
                update_check.parse_semver(raw)
        self.assertFalse(update_check.is_newer_version("0.1.0", "invalid"))


class UrlAndPayloadParsingTests(unittest.TestCase):
    def test_is_safe_url(self):
        for good in (
            "https://api.github.com/repos/hstpark/PipeCraft-Rust/releases/latest",
            "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v0.2.0",
            "http://127.0.0.1:8080/latest.json",
            "http://localhost/feed.json",
            "http://[::1]:9000/feed.json",
        ):
            self.assertTrue(update_check.is_safe_url(good), good)

        for bad in (
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://evil.example/release.json",
            "https://user:pass@example.com/release.json",
            "https://@example.com/release.json",
            "https://example.com\\path",
            "https://example.com/a\nb",
            "ftp://example.com/file",
            "https://example.com/a ",
        ):
            self.assertFalse(update_check.is_safe_url(bad), bad)

    def test_categorize_asset(self):
        self.assertEqual(update_check.categorize_asset("PipeCraft-Studio-Setup-0.2.0-x64.exe"), "studio_windows")
        self.assertEqual(update_check.categorize_asset("pipecraft-agent-windows-0.2.0-x64.zip"), "agent_windows")
        self.assertEqual(update_check.categorize_asset("pipecraft-agent-linux-0.2.0-x86_64.tar.gz"), "agent_linux")
        self.assertEqual(update_check.categorize_asset("pipecraft-agent-docker-0.2.0.zip"), "agent_docker")
        self.assertEqual(update_check.categorize_asset("pipecraft-agent-docker.zip"), "agent_docker")
        self.assertEqual(update_check.categorize_asset("SHA256SUMS.txt"), "checksums")
        self.assertEqual(update_check.categorize_asset("README.md"), "other")

    def test_parse_github_release_payload_and_strip_unsafe_urls(self):
        long_notes = ("가" * 15000)  # 45,000 UTF-8 bytes; must truncate cleanly <= 32 KiB
        payload = {
            "tag_name": "v0.2.0",
            "name": "PipeCraft 0.2.0",
            "body": long_notes,
            "html_url": "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v0.2.0",
            "published_at": "2026-12-27T00:00:00Z",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "PipeCraft-Studio-Setup-0.2.0-x64.exe",
                    "size": 123456,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v0.2.0/PipeCraft-Studio-Setup-0.2.0-x64.exe",
                    "digest": f"sha256:{SHA_A}",
                },
                {
                    "name": "pipecraft-agent-linux-0.2.0-x86_64.tar.gz",
                    "size": 654321,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v0.2.0/pipecraft-agent-linux-0.2.0-x86_64.tar.gz",
                    "sha256": SHA_B.upper(),
                },
                {
                    "name": "xss.exe",
                    "size": 1,
                    "browser_download_url": "javascript:alert(1)",
                },
                {
                    "name": "local.zip",
                    "size": 1,
                    "browser_download_url": "file:///tmp/local.zip",
                },
                {
                    "name": "insecure.zip",
                    "size": 1,
                    "browser_download_url": "http://evil.example/insecure.zip",
                },
                {
                    "name": "../escape.zip",
                    "size": 1,
                    "browser_download_url": "https://example.com/escape.zip",
                },
            ],
        }
        parsed = update_check.parse_release_payload(payload)
        self.assertEqual(parsed["tag_name"], "v0.2.0")
        self.assertEqual(parsed["version"], "0.2.0")
        self.assertEqual(parsed["name"], "PipeCraft 0.2.0")
        self.assertLessEqual(len(parsed["notes"].encode("utf-8")), update_check.MAX_NOTES_BYTES)
        parsed["notes"].encode("utf-8").decode("utf-8")
        self.assertEqual(len(parsed["assets"]), 2)
        self.assertEqual(parsed["assets"][0]["category"], "studio_windows")
        self.assertEqual(parsed["assets"][0]["sha256"], SHA_A.lower())
        self.assertEqual(parsed["assets"][1]["category"], "agent_linux")
        self.assertEqual(parsed["assets"][1]["sha256"], SHA_B.lower())

    def test_parse_custom_manifest_and_unsafe_release_url(self):
        payload = {
            "version": "0.2.1",
            "notes": "Bug fixes",
            "release_url": "http://evil.example/release",
            "assets": [
                {
                    "name": "SHA256SUMS.txt",
                    "size": 200,
                    "download_url": "https://releases.example.com/SHA256SUMS.txt",
                },
            ],
        }
        parsed = update_check.parse_release_payload(payload)
        self.assertEqual(parsed["tag_name"], "v0.2.1")
        self.assertEqual(parsed["version"], "0.2.1")
        self.assertEqual(parsed["notes"], "Bug fixes")
        self.assertEqual(parsed["html_url"], "")
        self.assertEqual(len(parsed["assets"]), 1)
        self.assertEqual(parsed["assets"][0]["category"], "checksums")

    def test_draft_and_prerelease_rejected(self):
        with self.assertRaises(ValueError):
            update_check.parse_release_payload({"tag_name": "v0.2.0", "draft": True})
        with self.assertRaises(ValueError):
            update_check.parse_release_payload({"tag_name": "v0.2.0", "prerelease": True})


class UpdateCheckerTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "tag_name": "v0.2.0",
            "name": "PipeCraft 0.2.0",
            "body": "Highlights for 0.2.0",
            "html_url": "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v0.2.0",
            "published_at": "2026-12-27T12:00:00Z",
            "assets": [
                {
                    "name": "pipecraft-agent-docker-0.2.0.zip",
                    "size": 4200,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v0.2.0/pipecraft-agent-docker-0.2.0.zip",
                    "digest": f"sha256:{SHA_B}",
                }
            ],
        }
        self.feed_server, self.feed_thread = _start_feed_server(self.payload)
        self.feed_url = f"http://127.0.0.1:{self.feed_server.server_address[1]}/releases/latest"
        self.addCleanup(self._stop_feed)

    def _stop_feed(self):
        self.feed_server.shutdown()
        self.feed_server.server_close()
        self.feed_thread.join(timeout=5)

    def test_detects_update_caches_and_respects_cooldown(self):
        now = 1_700_000_000.0
        checker = update_check.UpdateChecker(
            "0.1.0",
            enabled=True,
            feed_url=self.feed_url,
            interval_seconds=600,
            clock=lambda: now,
        )
        initial = checker.snapshot()
        self.assertEqual(initial["status"], "idle")
        self.assertFalse(initial["update_available"])

        first = checker.check_now()
        self.assertEqual(first["status"], "update_available")
        self.assertTrue(first["update_available"])
        self.assertEqual(first["latest_version"], "0.2.0")
        self.assertEqual(first["checked_at"], int(now))
        self.assertEqual(first["next_check_at"], int(now) + 600)
        self.assertEqual(self.feed_server.request_count, 1)
        self.assertEqual(self.feed_server.last_user_agent, "PipeCraft-ControlCenter/0.1.0")

        # Within MANUAL_COOLDOWN_SECONDS: does not refetch.
        now += 5
        cached = checker.check_now()
        self.assertEqual(self.feed_server.request_count, 1)
        self.assertEqual(cached["latest_version"], "0.2.0")

        # force=True bypasses cooldown.
        forced = checker.check_now(force=True)
        self.assertEqual(self.feed_server.request_count, 2)
        self.assertEqual(forced["status"], "update_available")

        # Within TTL: snapshot() stays cached without spawning background fetch.
        now += 300
        still_cached = checker.snapshot()
        self.assertEqual(self.feed_server.request_count, 2)
        self.assertEqual(still_cached["status"], "update_available")

        # Past TTL: snapshot() returns immediately and refreshes asynchronously.
        now += 400
        _ = checker.snapshot()
        deadline = time.monotonic() + 3.0
        while self.feed_server.request_count < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.feed_server.request_count, 3)

    def test_handles_http_500_and_timeout_gracefully(self):
        now = 1_700_000_000.0
        checker = update_check.UpdateChecker(
            "0.1.0",
            enabled=True,
            feed_url=self.feed_url,
            clock=lambda: now,
        )
        self.feed_server.mode = "error500"
        res = checker.check_now()
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error"], "http_500")
        self.assertEqual(res["next_check_at"], int(now) + update_check.ERROR_RETRY_SECONDS)

        def _timeout(_url):
            raise TimeoutError("timed out")

        timeout_checker = update_check.UpdateChecker(
            "0.1.0",
            enabled=True,
            feed_url=self.feed_url,
            clock=lambda: now,
            fetcher=_timeout,
        )
        res2 = timeout_checker.check_now()
        self.assertEqual(res2["status"], "error")
        self.assertEqual(res2["error"], "timeout")

    def test_disabled_env_values_and_invalid_url(self):
        for val in ("0", "false", "FALSE", "off", "no"):
            with mock.patch.dict(os.environ, {"PIPECRAFT_UPDATE_CHECK": val}):
                checker = update_check.UpdateChecker.from_env(start_background=True)
                snap = checker.snapshot()
                self.assertFalse(snap["enabled"])
                self.assertEqual(snap["status"], "disabled")
                self.assertEqual(checker.check_now(force=True)["status"], "disabled")

        with mock.patch.dict(
            os.environ,
            {
                "PIPECRAFT_UPDATE_CHECK": "1",
                "PIPECRAFT_UPDATE_URL": "http://evil.example/latest.json",
                "PIPECRAFT_UPDATE_INTERVAL_SECONDS": "10",
            },
        ):
            checker = update_check.UpdateChecker.from_env(start_background=True)
            self.assertFalse(checker.enabled)
            self.assertEqual(checker.interval_seconds, update_check.MIN_INTERVAL_SECONDS)
            self.assertEqual(checker.snapshot()["error"], "invalid_update_url")


class ControlCenterUpdatesApiTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "tag_name": "v0.2.0",
            "name": "PipeCraft 0.2.0",
            "body": "Release notes for 0.2.0",
            "html_url": "https://github.com/hstpark/PipeCraft-Rust/releases/tag/v0.2.0",
            "published_at": "2026-12-27T12:00:00Z",
            "assets": [
                {
                    "name": "PipeCraft-Studio-Setup-0.2.0-x64.exe",
                    "size": 1024,
                    "browser_download_url": "https://github.com/hstpark/PipeCraft-Rust/releases/download/v0.2.0/PipeCraft-Studio-Setup-0.2.0-x64.exe",
                    "digest": f"sha256:{SHA_A}",
                }
            ],
        }
        self.feed_server, self.feed_thread = _start_feed_server(self.payload)
        self.addCleanup(self._stop_feed)
        feed_url = f"http://127.0.0.1:{self.feed_server.server_address[1]}/releases/latest"

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db_path = Path(temp.name) / "control.db"
        control_center.ensure_db_initialized(self.db_path)
        self.now = 1_700_000_000.0
        self.ledger = control.Ledger(self.db_path, lease=30, attempts=2, clock=lambda: self.now)
        self.checker = update_check.UpdateChecker(
            "0.1.0",
            enabled=True,
            feed_url=feed_url,
            clock=lambda: self.now,
        )
        self.service = control_center.ControlCenterService(
            self.ledger, allow_dev_tokens=True, update_checker=self.checker
        )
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

    def _stop_feed(self):
        self.feed_server.shutdown()
        self.feed_server.server_close()
        self.feed_thread.join(timeout=5)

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
        cookie_pair = headers["Set-Cookie"].split(";", 1)[0]
        return {"Cookie": cookie_pair, "X-PipeCraft-CSRF": body["csrf_token"]}

    def test_updates_endpoints_overview_and_log_store(self):
        self.assertIn("/api/updates", log_store.POLLING_CONSOLE_PATHS)
        self.assertEqual(log_store.ACTION_CATEGORY_MAP["update_check"], "system")

        # Unauthenticated GET /api/updates -> 401
        status, _, _ = self.raw_request("GET", "/api/updates")
        self.assertEqual(status, 401)

        auth = self.login()

        # Authenticated GET /api/updates -> 200 idle
        status, _, raw = self.raw_request("GET", "/api/updates", headers=auth)
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["current_version"], "0.1.0")
        self.assertEqual(data["status"], "idle")

        # POST /api/updates/check without CSRF -> 403
        status, _, _ = self.raw_request(
            "POST", "/api/updates/check", {}, headers={"Cookie": auth["Cookie"]}
        )
        self.assertEqual(status, 403)

        # POST /api/updates/check with CSRF -> 200 update_available
        status, _, raw = self.raw_request("POST", "/api/updates/check", {}, headers=auth)
        self.assertEqual(status, 200)
        checked = json.loads(raw)
        self.assertTrue(checked["update_available"])
        self.assertEqual(checked["latest_version"], "0.2.0")
        self.assertEqual(checked["status"], "update_available")
        self.assertEqual(checked["release"]["tag_name"], "v0.2.0")

        # GET /api/overview includes updates summary
        status, _, raw = self.raw_request("GET", "/api/overview", headers=auth)
        self.assertEqual(status, 200)
        overview = json.loads(raw)
        self.assertIn("updates", overview)
        upd = overview["updates"]
        self.assertTrue(upd["update_available"])
        self.assertEqual(upd["current_version"], "0.1.0")
        self.assertEqual(upd["latest_version"], "0.2.0")
        self.assertEqual(upd["release_tag"], "v0.2.0")
        self.assertEqual(upd["release_url"], self.payload["html_url"])

        # Audit log records update_check with category=system and 401 auth_denied; 200 polling GET /api/updates is omitted
        logs = self.service.list_logs(action="update_check")["logs"]
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["category"], "system")
        all_updates_get_logs = [
            row
            for row in self.service.list_logs(limit=50)["logs"]
            if row["method"] == "GET" and row["path"] == "/api/updates"
        ]
        self.assertEqual([row["status_code"] for row in all_updates_get_logs], [401])
        self.assertEqual(all_updates_get_logs[0]["action"], "auth_denied")


if __name__ == "__main__":
    unittest.main()
