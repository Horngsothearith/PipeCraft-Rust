#!/usr/bin/env python3
"""Tests for PipeCraft Private Registry: role separation, immutability, mTLS, and native agent E2E."""

import hashlib
from http.client import HTTPConnection, HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

import private_registry as pr


OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
HAVE_OPENSSL = Path(OPENSSL).is_file() or shutil.which("openssl") is not None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def make_bundle(name="Orders", *, with_connections=False):
    project = json.dumps({"version": 2, "name": name, "steps": [], "links": []}, separators=(",", ":")).encode("utf-8")
    digest = sha256(project)
    record = {
        "runtime": "db-v1" if with_connections else "csv-v1",
        "digest": digest,
        "inputs": ["orders.csv"] if not with_connections else [],
        "output": "db:pg/out" if with_connections else "paid-orders",
    }
    conns = None
    if with_connections:
        conns = json.dumps({"pg": {"host": "db.internal"}}, separators=(",", ":")).encode("utf-8")
        record["db_bindings"] = ["pg"]
        record["connections_sha256"] = sha256(conns)
    release = json.dumps({"record": record, "signature": "1" * 128}, separators=(",", ":")).encode("utf-8")
    return digest, project, release, conns


def make_approval(digest, tenant="demo", environment="qa", pool="default", binding="v1",
                  issued=None, expires=None, sig_char="2"):
    now = int(time.time())
    issued = now - 10 if issued is None else issued
    expires = now + 3600 if expires is None else expires
    return json.dumps({
        "record": {
            "digest": digest,
            "scope": {"tenant": tenant, "environment": environment, "pool": pool, "binding": binding},
            "issued": issued,
            "expires": expires,
        },
        "signature": sig_char * 128,
    }, separators=(",", ":")).encode("utf-8")


def mint_ca_and_leaves(root, leaf_specs):
    cnf = root / "ca.cnf"
    cnf.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="utf-8")
    ca_cert, ca_key = root / "ca.pem", root / "ca.key"
    subprocess.run(
        [OPENSSL, "req", "-config", str(cnf), "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "7",
         "-subj", "/CN=PipeCraft Test CA", "-out", str(ca_cert), "-keyout", str(ca_key),
         "-addext", "subjectKeyIdentifier=hash",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        check=True, capture_output=True,
    )
    out = {}
    for name, ext_text in leaf_specs:
        ext_file = root / f"{name}.ext"
        ext_file.write_text(ext_text + "\nauthorityKeyIdentifier=keyid\n", encoding="utf-8")
        key = root / f"{name}.key"
        csr = root / f"{name}.csr"
        cert = root / f"{name}.pem"
        subprocess.run(
            [OPENSSL, "req", "-config", str(cnf), "-new", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr)],
            check=True, capture_output=True,
        )
        subprocess.run(
            [OPENSSL, "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-CAcreateserial", "-days", "7", "-out", str(cert), "-extfile", str(ext_file)],
            check=True, capture_output=True,
        )
        out[name] = (cert, key)
    return ca_cert, out


def http_req(port, method, path, body=None, headers=None, *, tls_ctx=None):
    cls = HTTPSConnection if tls_ctx is not None else HTTPConnection
    kwargs = {"context": tls_ctx} if tls_ctx is not None else {}
    conn = cls("127.0.0.1", port, timeout=10, **kwargs)
    try:
        hdrs = dict(headers or {})
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, (bytes, bytearray)):
            payload = bytes(body)
        else:
            payload = None
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


class PrivateRegistryLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "registry"
        self.reg = pr.Registry(self.root).init()
        self.tokens = {}
        for name, role, pool, binding in (
            ("ci-01", "ci", "default", None),
            ("app-01", "approver", "default", None),
            ("ag-v1", "agent", "default", "v1"),
            ("ag-v2", "agent", "default", "v2"),
            ("ag-other", "agent", "other", "v1"),
        ):
            tok = secrets.token_hex(24)
            self.tokens[name] = tok
            self.reg.allow(name, role, ("demo", "qa", pool), "token", tok.encode("ascii"), binding=binding)
        self.server = pr.Server(("127.0.0.1", 0), self.reg, tls=None)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def hdr(self, name, **extra):
        h = {"Authorization": f"Bearer {self.tokens[name]}"}
        h.update(extra)
        return h

    def test_revoked_request_cannot_commit_with_a_stale_identity(self):
        who = self.reg.authenticate("token", self.tokens["ci-01"].encode())
        self.reg.revoke("ci-01")
        with self.assertRaises(pr.Error) as rejected:
            self.reg.publish_bundle(who, *make_bundle())
        self.assertEqual(rejected.exception.status, 403)
        self.reg.allow("ci-01", "ci", ("demo", "qa", "default"), "token", secrets.token_bytes(24))
        with self.assertRaises(pr.Error):
            self.reg.list_releases(who)

    def test_reapprove_repairs_interrupted_file_write(self):
        digest, proj, rel, _ = make_bundle()
        who = lambda name: self.reg.authenticate("token", self.tokens[name].encode())
        self.reg.publish_bundle(who("ci-01"), digest, proj, rel)
        approval = make_approval(digest)
        self.reg.approve_digest(who("app-01"), digest, approval)
        folder = self.reg.blobs / digest / "approvals"
        (folder / pr.approval_filename("demo", "qa", "default", "v1")).write_bytes(b"interrupted")
        with self.assertRaises(pr.Error):
            self.reg.fetch_file(who("ag-v1"), digest, "approval.json")
        self.reg.approve_digest(who("app-01"), digest, approval)
        self.assertEqual(self.reg.fetch_file(who("ag-v1"), digest, "approval.json"), approval)

    def test_full_three_role_lifecycle_and_separation_of_duties(self):
        status, _, body = http_req(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok"})

        digest, proj, rel, _ = make_bundle()

        # Non-CI cannot publish
        for bad in ("app-01", "ag-v1"):
            s, _, _ = http_req(self.port, "POST", f"/releases/{digest}",
                               {"project": proj.decode(), "release": rel.decode()}, self.hdr(bad))
            self.assertEqual(s, 403)

        # CI publishes release (idempotent on repeat)
        s, _, b = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode()}, self.hdr("ci-01"))
        self.assertEqual(s, 200)
        self.assertFalse(json.loads(b)["idempotent"])
        s, _, b = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode()}, self.hdr("ci-01"))
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(b)["idempotent"])

        # CI cannot fetch files or upload approvals
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr("ci-01"))
        self.assertEqual(s, 403)
        approval = make_approval(digest)
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", approval,
                           self.hdr("ci-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 403)

        # Agent cannot fetch unapproved release or list catalog
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 404)
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 404)
        s, _, _ = http_req(self.port, "GET", "/releases", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 403)

        # Approver inspects CI-signed files (but cannot fetch approval.json)
        s, hdrs, raw_p = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr("app-01"))
        self.assertEqual(s, 200)
        self.assertEqual(raw_p, proj)
        self.assertEqual(hdrs.get("X-PipeCraft-Digest"), digest)
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/approval.json", headers=self.hdr("app-01"))
        self.assertEqual(s, 403)

        # Agent cannot upload approval
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", approval,
                           self.hdr("ag-v1", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 403)

        # Wrong-scope approval rejected
        wrong_scope = make_approval(digest, pool="other")
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", wrong_scope,
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 403)

        # Independent approver approves v1
        now = int(time.time())
        app_v1 = make_approval(digest, binding="v1", issued=now - 20, expires=now + 3600, sig_char="2")
        s, _, b = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", app_v1,
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 200)
        self.assertFalse(json.loads(b)["idempotent"])

        # Idempotent re-PUT accepted; stale/equal timestamp with different bytes rejected
        s, _, b = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", app_v1,
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(b)["idempotent"])
        stale = make_approval(digest, binding="v1", issued=now - 20, expires=now + 7200, sig_char="3")
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", stale,
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 409)

        # Newer approval replaces older
        newer = make_approval(digest, binding="v1", issued=now - 10, expires=now + 7200, sig_char="4")
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", newer,
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 200)

        # Matching agent (v1) can fetch all 3 files; wrong binding (v2) and wrong pool get 404
        for fname, expected in (("project.flow.json", proj), ("release.json", rel), ("approval.json", newer)):
            s, _, data = http_req(self.port, "GET", f"/releases/{digest}/{fname}", headers=self.hdr("ag-v1"))
            self.assertEqual(s, 200)
            self.assertEqual(data, expected)
        for bad_agent in ("ag-v2", "ag-other"):
            s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr(bad_agent))
            self.assertEqual(s, 404)

        # Revocation blocks immediately
        self.reg.revoke("ag-v1")
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 403)

    def test_db_bundle_with_connections_and_conflict_checks(self):
        digest, proj, rel, conns = make_bundle(name="DbSync", with_connections=True)
        # Missing connections rejected
        s, _, b = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode()}, self.hdr("ci-01"))
        self.assertEqual(s, 400)
        self.assertEqual(json.loads(b)["error"], "missing_connections")

        # Tampered connections rejected
        bad_conn = b'{"pg":{"host":"evil"}}'
        s, _, b = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode(), "connections": bad_conn.decode()},
                           self.hdr("ci-01"))
        self.assertEqual(s, 400)
        self.assertEqual(json.loads(b)["error"], "connections_digest_mismatch")

        # Valid publish + approve + fetch
        s, _, _ = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode(), "connections": conns.decode()},
                           self.hdr("ci-01"))
        self.assertEqual(s, 200)
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", make_approval(digest),
                           self.hdr("app-01", **{"Content-Type": "application/json"}))
        self.assertEqual(s, 200)
        s, _, got_conns = http_req(self.port, "GET", f"/releases/{digest}/connections.json", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 200)
        self.assertEqual(got_conns, conns)

    def test_hardening_and_rejections(self):
        # Mismatched digest rejected
        digest, proj, rel, _ = make_bundle("Good")
        s, _, _ = http_req(self.port, "POST", f"/releases/{'a' * 64}",
                           {"project": proj.decode(), "release": rel.decode()}, self.hdr("ci-01"))
        self.assertEqual(s, 400)

        # Path traversal / invalid routes rejected
        for bad_path in (f"/releases/{digest}/../registry.db", "/releases/../../etc/passwd", "/releases/UPPER"):
            s, _, _ = http_req(self.port, "GET", bad_path, headers=self.hdr("app-01"))
            self.assertIn(s, (400, 404))

        # Credential reuse across principals rejected
        with self.assertRaises(pr.Error) as ctx:
            self.reg.allow("dup", "ci", ("demo", "qa", "default"), "token", self.tokens["ci-01"].encode("ascii"))
        self.assertEqual(ctx.exception.status, 409)

        # Spoofed principal header rejected
        s, _, _ = http_req(self.port, "GET", "/releases",
                           headers=self.hdr("ci-01", **{"X-PipeCraft-Principal": "app-01"}))
        self.assertEqual(s, 403)

        # Dev-loopback refuses non-loopback host
        with self.assertRaises(pr.Error):
            pr.Server(("0.0.0.0", 0), self.reg, tls=None)

        # Audit events contain no raw project payload
        events_json = json.dumps(self.reg.events())
        self.assertNotIn("db.internal", events_json)
        self.assertNotIn("steps", events_json)

    def test_revoke_approval_cli_and_audit_stream(self):
        import io
        from unittest import mock

        digest, proj, rel, _ = make_bundle("RevokeMe")
        who = lambda name: self.reg.authenticate("token", self.tokens[name].encode())
        self.reg.publish_bundle(who("ci-01"), digest, proj, rel)
        self.reg.approve_digest(who("app-01"), digest, make_approval(digest))
        self.assertEqual(len(self.reg.fetch_file(who("ag-v1"), digest, "approval.json")) > 0, True)

        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with mock.patch.dict(os.environ, {"PIPECRAFT_AUDIT_STDOUT": "1"}):
            with mock.patch("sys.stderr", stderr_buf), mock.patch("sys.stdout", stdout_buf):
                rc = pr.main([
                    "--root", str(self.root), "revoke-approval",
                    "--digest", digest, "--tenant", "demo", "--environment", "qa",
                    "--pool", "default", "--binding", "v1",
                ])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(stdout_buf.getvalue())["revoked"])
        audit_records = [json.loads(line) for line in stderr_buf.getvalue().splitlines()]
        self.assertEqual(audit_records[-1]["component"], "registry")
        self.assertEqual(audit_records[-1]["action"], "approval_revoked")
        self.assertEqual(audit_records[-1]["level"], "warn")
        self.assertEqual(audit_records[-1]["digest"], digest)
        self.assertEqual(audit_records[-1]["binding"], "v1")

        # Approval file gone and agent fetch denied; second revoke returns 404
        app_path = self.reg.blobs / digest / "approvals" / pr.approval_filename("demo", "qa", "default", "v1")
        self.assertFalse(app_path.exists())
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", headers=self.hdr("ag-v1"))
        self.assertEqual(s, 404)
        with self.assertRaises(pr.Error) as ctx:
            self.reg.revoke_approval(digest, ("demo", "qa", "default"), "v1")
        self.assertEqual(ctx.exception.status, 404)
        # Empty approvals directory after revoking last approval must remain valid
        self.assertTrue(self.reg.verify_integrity()["ok"])

    def test_verify_integrity_clean_tampered_and_orphans(self):
        import io
        from unittest import mock

        digest, proj, rel, _ = make_bundle("ScrubMe")
        who = lambda name: self.reg.authenticate("token", self.tokens[name].encode())
        self.reg.publish_bundle(who("ci-01"), digest, proj, rel)
        self.reg.approve_digest(who("app-01"), digest, make_approval(digest))

        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            self.assertEqual(pr.main(["--root", str(self.root), "verify"]), 0)
        res = json.loads(out.getvalue())
        self.assertEqual(res, {"ok": True, "releases": 1, "approvals": 1, "errors": []})

        # Orphan dir under blobs/
        orphan_dir = self.reg.blobs / ("b" * 64)
        orphan_dir.mkdir()
        self.assertFalse(self.reg.verify_integrity()["ok"])
        orphan_dir.rmdir()

        # Orphan file under blobs/<digest>/
        orphan_file = self.reg.blobs / digest / "extra.json"
        orphan_file.write_bytes(b"{}")
        res = self.reg.verify_integrity()
        self.assertFalse(res["ok"])
        self.assertTrue(any("orphan_file" in e for e in res["errors"]))
        orphan_file.unlink()

        # Orphan approval under blobs/<digest>/approvals/
        orphan_app = self.reg.blobs / digest / "approvals" / "demo__qa__default__ghost.json"
        orphan_app.write_bytes(b"{}")
        res = self.reg.verify_integrity()
        self.assertFalse(res["ok"])
        self.assertTrue(any("orphan_approval" in e for e in res["errors"]))
        orphan_app.unlink()

        # Tampered project.flow.json
        proj_path = self.reg.blobs / digest / "project.flow.json"
        proj_path.write_bytes(b'{"tampered":true}')
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            self.assertEqual(pr.main(["--root", str(self.root), "verify"]), 1)
        res = json.loads(out.getvalue())
        self.assertFalse(res["ok"])
        self.assertTrue(any("hash_mismatch" in e for e in res["errors"]))
        proj_path.write_bytes(proj)

        # Hardlink rejected
        hl_path = self.root / "hardlink-copy.json"
        os.link(proj_path, hl_path)
        try:
            res = self.reg.verify_integrity()
            self.assertFalse(res["ok"])
            self.assertTrue(any("hardlink" in e for e in res["errors"]))
        finally:
            hl_path.unlink(missing_ok=True)
        self.assertTrue(self.reg.verify_integrity()["ok"])


@unittest.skipUnless(HAVE_OPENSSL, "OpenSSL CLI required for mTLS tests")
class PrivateRegistryMtlsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        ca_cert, minted = mint_ca_and_leaves(
            self.dir,
            [
                ("server", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost"),
                ("ci", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"),
                ("approver", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"),
                ("worker", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"),
            ],
        )
        srv_cert, srv_key = minted["server"]
        self.ca_cert = ca_cert
        self.certs = {}
        self.reg = pr.Registry(self.dir / "registry").init()
        for name, role, binding in (("ci", "ci", None), ("approver", "approver", None), ("worker", "agent", "v1")):
            cert, key = minted[name]
            self.certs[name] = (cert, key)
            self.reg.allow(name, role, ("demo", "qa", "default"), "cert",
                           pr.cert_der_from_pem(cert), binding=binding)
        tls = pr.tls_context(str(srv_cert), str(srv_key), str(ca_cert))
        self.server = pr.Server(("127.0.0.1", 0), self.reg, tls=tls)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def client_ctx(self, name):
        cert, key = self.certs[name]
        ctx = ssl.create_default_context(cafile=str(self.ca_cert))
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        return ctx

    def test_mtls_rejects_bearer_and_supports_full_flow(self):
        digest, proj, rel, _ = make_bundle("MtlsJob")
        ci_ctx = self.client_ctx("ci")
        app_ctx = self.client_ctx("approver")
        ag_ctx = self.client_ctx("worker")

        # Authorization header forbidden in mTLS mode
        s, _, _ = http_req(self.port, "GET", "/releases", headers={"Authorization": "Bearer abcdef0123456789"},
                           tls_ctx=ci_ctx)
        self.assertEqual(s, 403)

        db_digest, db_proj, db_release, conns = make_bundle("Embedded", with_connections=True)
        s, _, body = http_req(self.port, "POST", f"/releases/{db_digest}",
                              {"project": db_proj.decode(), "release": db_release.decode(),
                               "connections": conns.decode()}, tls_ctx=ci_ctx)
        self.assertEqual(s, 403)
        self.assertEqual(json.loads(body)["error"], "private_bindings_required")

        # Publish -> Approve -> Fetch over real mTLS
        s, _, _ = http_req(self.port, "POST", f"/releases/{digest}",
                           {"project": proj.decode(), "release": rel.decode()}, tls_ctx=ci_ctx)
        self.assertEqual(s, 200)
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", make_approval(digest),
                           {"Content-Type": "application/json"}, tls_ctx=app_ctx)
        self.assertEqual(s, 200)
        s, _, got = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", tls_ctx=ag_ctx)
        self.assertEqual(s, 200)
        self.assertEqual(got, proj)

        # DELETE approval over mTLS: CI and agent forbidden, approver allowed once, then 404
        for bad_ctx in (ci_ctx, ag_ctx):
            s, _, _ = http_req(self.port, "DELETE", f"/releases/{digest}/approvals/v1", tls_ctx=bad_ctx)
            self.assertEqual(s, 403)
        s, _, body = http_req(self.port, "DELETE", f"/releases/{digest}/approvals/v1", tls_ctx=app_ctx)
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(body)["revoked"])
        s, _, _ = http_req(self.port, "DELETE", f"/releases/{digest}/approvals/v1", tls_ctx=app_ctx)
        self.assertEqual(s, 404)
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", tls_ctx=ag_ctx)
        self.assertEqual(s, 404)

        # Revoked approver cannot delete approvals
        s, _, _ = http_req(self.port, "PUT", f"/releases/{digest}/approval.json", make_approval(digest),
                           {"Content-Type": "application/json"}, tls_ctx=app_ctx)
        self.assertEqual(s, 200)
        self.reg.revoke("approver")
        s, _, _ = http_req(self.port, "DELETE", f"/releases/{digest}/approvals/v1", tls_ctx=app_ctx)
        self.assertEqual(s, 403)

    def test_native_agent_publish_approve_and_fetch_over_mtls(self):
        agent_bin = Path(__file__).resolve().parents[2] / "target" / "release" / (
            "pipecraft-agent.exe" if os.name == "nt" else "pipecraft-agent"
        )
        if not agent_bin.is_file():
            self.skipTest("Build pipecraft-agent release binary to run native E2E test")
        url = f"https://127.0.0.1:{self.port}"
        fixture = Path(__file__).resolve().parents[2] / "crates" / "pipecraft-agent" / "fixtures" / "orders" / "project.flow.json"

        def run_agent(*args):
            res = subprocess.run([str(agent_bin), *args], capture_output=True, text=True)
            if res.returncode != 0:
                raise AssertionError(f"pipecraft-agent failed: {args}\n{res.stdout}\n{res.stderr}")
            return res.stdout.strip()

        ci_root = self.dir / "ci-state"
        app_root = self.dir / "app-state"
        run_agent("init", "--root", str(ci_root), "--agent", "ci", "--private-registry-url", url)
        run_agent("init", "--root", str(app_root), "--agent", "approver", "--private-registry-url", url)

        rel_key, rel_pub = self.dir / "release.key", self.dir / "release.pub"
        app_key, app_pub = self.dir / "approval.key", self.dir / "approval.pub"
        run_agent("keygen", "--private", str(rel_key), "--public", str(rel_pub))
        run_agent("keygen", "--private", str(app_key), "--public", str(app_pub))

        for root, name, pem in ((ci_root, "ci", "ci.pem"), (app_root, "approver", "approver.pem")):
            shutil.copyfile(self.ca_cert, root / "trust" / "ca.pem")
            cert, key = self.certs[name]
            (root / "trust" / pem).write_bytes(cert.read_bytes() + key.read_bytes())
            shutil.copyfile(rel_pub, root / "trust" / "release.pub")
            shutil.copyfile(app_pub, root / "trust" / "approval.pub")

        # 1. CI packs and publishes signed release (no approval yet)
        digest = json.loads(run_agent(
            "pack", "--config", str(ci_root / "agent.json"),
            "--project", str(fixture), "--key", str(rel_key),
        ))["digest"]
        pub_out = json.loads(run_agent(
            "publish-private", "--config", str(ci_root / "agent.json"),
            "--digest", digest, "--from", str(ci_root / "registry" / digest),
            "--registry-url", url,
        ))
        self.assertTrue(pub_out["published"])
        self.assertEqual(pub_out["digest"], digest)

        # Agent still cannot fetch before approval
        s, _, _ = http_req(self.port, "GET", f"/releases/{digest}/project.flow.json", tls_ctx=self.client_ctx("worker"))
        self.assertEqual(s, 404)

        # 2. Independent approver fetches from registry, verifies release, signs & pushes approval.json
        app_out = json.loads(run_agent(
            "approve", "--config", str(app_root / "agent.json"),
            "--digest", digest, "--key", str(app_key), "--registry-url", url,
        ))
        self.assertTrue(app_out["approved"])

        # 3. Worker fetches approved bundle over mTLS and verifies locally
        worker_root = self.dir / "worker-state"
        run_agent("init", "--root", str(worker_root), "--agent", "worker", "--private-registry-url", url)
        shutil.copyfile(self.ca_cert, worker_root / "trust" / "ca.pem")
        wcert, wkey = self.certs["worker"]
        (worker_root / "trust" / "client.pem").write_bytes(wcert.read_bytes() + wkey.read_bytes())
        shutil.copyfile(rel_pub, worker_root / "trust" / "release.pub")
        shutil.copyfile(app_pub, worker_root / "trust" / "approval.pub")

        fetched = self.dir / "fetched"
        fetched.mkdir()
        ag_ctx = self.client_ctx("worker")
        for fname in ("project.flow.json", "release.json", "approval.json"):
            s, _, data = http_req(self.port, "GET", f"/releases/{digest}/{fname}", tls_ctx=ag_ctx)
            self.assertEqual(s, 200)
            (fetched / fname).write_bytes(data)

        run_agent("install-release", "--config", str(worker_root / "agent.json"),
                  "--digest", digest, "--from", str(fetched))
        chk = json.loads(run_agent("check", "--config", str(worker_root / "agent.json"), "--digest", digest))
        self.assertTrue(chk["approved"])
        self.assertEqual(chk["runtime"], "csv-v1")


if __name__ == "__main__":
    unittest.main()
