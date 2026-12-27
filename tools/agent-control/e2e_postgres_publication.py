"""Exercise the Linux ODBC publisher on loopback inside a disposable Docker network namespace.

Run with python -B tools/agent-control/e2e_postgres_publication.py.
Set PIPECRAFT_DB_TEST_IMAGE to reuse a local agent image built from this checkout.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import unittest


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONFIG = "/state/agent.json"
PENDING = "/state/journal/pending.json"
REGISTRY = "http://127.0.0.1:9444"
QUERY = """SELECT id, payload, current_setting('transaction_read_only') AS ro,
                  current_setting('transaction_isolation') AS isolation,
                  (SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS tls
           FROM public.source_rows ORDER BY id"""
OUTPUT = "db:publisher/public.exported"
# All credentials belong to disposable containers with no external network.
TOKEN = "local-fixture-for-odbc-connection"
SERVER = """
import control
from pathlib import Path

class Interrupted(control.Handler):
    def reply(self, status, obj=None):
        if status == 200 and self.path in ('/runs/recover/permit', '/runs/upsert/permit'):
            # The grant is durable but the response never reaches the worker.
            self.close_connection = True
            return
        super().reply(status, obj)

    def dispatch(self):
        if self.path == '/runs/cancel/permit':
            control.execute(control.parser().parse_args(['--db', 'test.db', 'cancel', '--run-id', 'cancel']))
        if self.path == '/runs/recover/finish' and not Path('interrupted').exists():
            Path('interrupted').touch()
            raise control.Error(503, 'unavailable')
        if self.path == '/runs/upsert/finish' and not Path('upsert-interrupted').exists():
            Path('upsert-interrupted').touch()
            raise control.Error(503, 'unavailable')
        return super().dispatch()

with control.Server(('127.0.0.1', 9443), control.Ledger('test.db')) as server:
    server.RequestHandlerClass = Interrupted
    server.serve_forever()
"""


def docker(*args, data=None, fail=False):
    completed = subprocess.run(["docker", *args], text=True, encoding="utf-8", errors="replace",
                               capture_output=True, input=data, timeout=120)
    if (completed.returncode == 0) == fail:
        raise AssertionError(f"docker {args[0]} returned {completed.returncode}\n"
                             f"{completed.stdout}\n{completed.stderr}")
    return completed.stdout.strip()


def write_file(container, path, data):
    docker("exec", "-i", container, "sh", "-ec", 'umask 077; cat > "$1"', "write", path, data=data)


class DatabasePublisher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cleanup = ExitStack()
        cls.addClassCleanup(cls.cleanup.close)
        label = "pc-dbtest-" + secrets.token_hex(6)
        image = os.environ.get("PIPECRAFT_DB_TEST_IMAGE")
        if not image:
            image = label + "-worker"
            subprocess.run(["docker", "build", "--target", "agent", "-f", "deploy/agent/docker/Dockerfile",
                            "-t", image, "."], cwd=ROOT, timeout=1200, check=True)
            cls.cleanup.callback(docker, "image", "rm", image)

        def start(suffix, *args):
            cid = docker("run", "-d", "--name", label + suffix, *args)
            cls.cleanup.callback(docker, "rm", "-fv", cid)
            return cid

        cls.pg = start("-pg", "--network", "none", "-e", "POSTGRES_PASSWORD=" + secrets.token_hex(16),
                       "--tmpfs", "/var/lib/postgresql/data", "postgres:16-alpine")
        net = "container:" + cls.pg
        cls.ci = start("-ci", "--network", net, image, "sleep", "infinity")
        cls.approver = start("-approver", "--network", net, image, "sleep", "infinity")
        cls.worker = start("-worker", "--network", net, "-e", "PGSSLROOTCERT=/tmp/root.crt",
                           "-e", "READER_PASSWORD=sourceonly",
                           "-e", "WRITER_PASSWORD=publishonly", image, "sleep", "infinity")
        cls.control = start("-control", "--network", net, "--workdir", "/tmp",
                            "python:3.12-slim", "sleep", "infinity")
        for name in ("control.py", "log_store.py"):
            docker("cp", str(HERE / name), cls.control + ":/tmp/")
        write_file(cls.control, "/tmp/token", TOKEN)
        cls.admin("allow", "--agent", "node1", "--pool", "database", "--token-file", "/tmp/token")
        write_file(cls.control, "/tmp/serve.py", SERVER)
        docker("exec", "-d", cls.control, "python", "-B", "serve.py")
        for _ in range(60):
            if "accepting connections" in docker("exec", cls.pg, "sh", "-c",
                                                  "pg_isready -h 127.0.0.1 -U postgres || true"):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Temporary PostgreSQL server did not become ready")
        # A disposable leaf with an IP SAN exercises libpq's verify-full path.
        docker("exec", cls.control, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
               "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
               "-days", "1", "-keyout", "/tmp/server.key", "-out", "/tmp/server.crt")
        for name in ("server.crt", "server.key"):
            raw = docker("exec", cls.control, "cat", "/tmp/" + name) + "\n"
            docker("exec", "-i", "-u", "postgres", cls.pg, "sh", "-ec", 'umask 077; cat > "$1"',
                   "write", "/tmp/" + name, data=raw)
            if name == "server.crt":
                write_file(cls.worker, "/tmp/root.crt", raw)
        cls.sql("""
            ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt';
            ALTER SYSTEM SET ssl_key_file = '/tmp/server.key';
            ALTER SYSTEM SET ssl = 'on';
            SELECT pg_reload_conf();
        """)
        cls.sql((ROOT / "deploy/agent/postgres-publication.sql").read_text(encoding="utf-8"))
        cls.sql("""
            CREATE ROLE pc_reader LOGIN PASSWORD 'sourceonly';
            CREATE ROLE pc_writer LOGIN PASSWORD 'publishonly';
            CREATE TABLE public.source_rows(id integer, payload text);
            INSERT INTO public.source_rows SELECT n, 'private-payload-' || n FROM generate_series(1,1001) AS n;
            UPDATE public.source_rows SET payload = E'café,\\nปากกา ''\\\\' WHERE id = 1;
            CREATE TABLE public.exported(id integer, payload text, ro text, isolation text, tls text);
            GRANT SELECT ON public.source_rows TO pc_reader;
            GRANT SELECT, INSERT ON public.exported TO pc_writer;
            GRANT USAGE ON SCHEMA pipecraft TO pc_writer;
            GRANT SELECT ON pipecraft.installation TO pc_writer;
            GRANT SELECT, INSERT ON pipecraft.receipts, pipecraft.progress TO pc_writer;
        """)
        reg = start("-registry", "--network", net, "--workdir", "/tmp", "python:3.12-slim", "sleep", "infinity")
        docker("cp", str(HERE / "private_registry.py"), reg + ":/tmp/")
        registry = [reg, "python", "-B", "private_registry.py", "--root", "/tmp/registry"]
        docker("exec", *registry, "init")
        for container, name, role in ((cls.worker, "node1", "agent"), (cls.ci, "ci", "ci"),
                                      (cls.approver, "approver", "approver")):
            credentials = TOKEN if container == cls.worker else secrets.token_hex(24)
            write_file(reg, "/tmp/token", credentials)
            docker("exec", *registry, "allow-" + role, "--name", name, "--pool", "database",
                   "--token-file", "/tmp/token")
            config = docker("exec", container, "pipecraft-agent", "init", "--root", "/state", "--agent", name,
                            "--allow-db", "--pool", "database", "--private-registry-url", REGISTRY,
                            "--endpoint", "http://127.0.0.1:9443", "--dev-loopback")
            if json.loads(config)["runtimes"] != ["db-v1"]:
                raise AssertionError("database pool advertised additional runtimes")
            write_file(container, "/state/trust/token", credentials)
        docker("exec", "-d", *registry, "serve", "--dev-loopback")
        for owner, role in ((cls.ci, "release"), (cls.approver, "approval")):
            public = f"/state/trust/{role}.pub"
            docker("exec", owner, "pipecraft-agent", "keygen", "--private", f"/tmp/{role}.key", "--public", public)
            encoded = docker("exec", owner, "base64", public)
            for node in (cls.ci, cls.approver, cls.worker):
                if node != owner:
                    docker("exec", "-i", node, "sh", "-ec", 'umask 077; base64 -d > "$1"', "write", public, data=encoded)
        for name, user, key in (("reader", "pc_reader", "READER_PASSWORD"),
                                ("publisher", "pc_writer", "WRITER_PASSWORD")):
            profile = {"name": name, "provider": "PostgreSQL", "driver": "PostgreSQL Unicode",
                       "host": "127.0.0.1", "database": "postgres", "useTls": True,
                       "username": user, "passwordEnv": key}
            write_file(cls.worker, "/tmp/profile.json", json.dumps(profile))
            cls.agent("bind-connection", "--config", CONFIG, "--name", name, "--file", "/tmp/profile.json")

    @classmethod
    def sql(cls, sql):
        return docker("exec", "-i", cls.pg, "psql", "-U", "postgres", "-XAtq", "-v", "ON_ERROR_STOP=1", data=sql)

    @classmethod
    def admin(cls, *args):
        return json.loads(docker("exec", cls.control, "python", "-B", "control.py", "--db", "test.db", *args))

    @classmethod
    def agent(cls, *args, fail=False):
        return docker("exec", cls.worker, "pipecraft-agent", *args, fail=fail)

    def state(self, name):
        return self.admin("show", "--run-id", name)["state"]

    def read(self, path):
        return json.loads(docker("exec", self.worker, "cat", path))

    def once(self, fail=False):
        return self.agent("serve", "--config", CONFIG, "--once", fail=fail)

    def launch(self, name, *, limit=1001, target="dbOutput", approve=True, writer=None, query=QUERY,
               filter_col="id", filter_val="2", key_path="/tmp/release.key"):
        writer = writer or ["publisher", "public.exported", "Append rows", "111", "Show error"]
        project = {
            "version": 2, "name": "Private snapshot " + name,
            "steps": [
                {"component": "dbInput", "values": ["reader", query, str(limit)], "key": "source"},
                {"component": "filter", "values": [filter_col, "Does not equal", filter_val], "key": "keep"},
                {"component": target, "values": writer if target == "dbOutput" else ["records", "CSV"], "key": "out"},
            ],
            "links": [{"from": "source", "to": "keep"}, {"from": "keep", "to": "out"}]
        }
        write_file(self.ci, "/tmp/project.json", json.dumps(project))
        digest = json.loads(docker("exec", self.ci, "pipecraft-agent", "pack", "--config", CONFIG,
                                   "--project", "/tmp/project.json", "--key", key_path))["digest"]
        docker("exec", self.ci, "pipecraft-agent", "publish-private", "--config", CONFIG,
               "--digest", digest, "--from", "/state/registry/" + digest, "--registry-url", REGISTRY)
        if approve:
            docker("exec", self.approver, "pipecraft-agent", "approve", "--config", CONFIG,
                   "--digest", digest, "--key", "/tmp/approval.key", "--registry-url", REGISTRY)
        self.admin("enqueue", "--run-id", name, "--pool", "database", "--runtime", "db-v1", "--digest", digest)
        return digest

    def counts(self):
        return self.sql("SELECT (SELECT count(*) FROM exported), (SELECT count(*) FROM pipecraft.receipts), "
                        "(SELECT count(*) FROM pipecraft.progress)")

    def test_01_source_cap_and_cancellation_do_not_publish(self):
        self.launch("unapproved", approve=False)
        self.once(fail=True)
        self.assertEqual(self.admin("show", "--run-id", "unapproved")["code"], "invalid_release")
        self.launch("unknown-ca")
        docker("exec", self.worker, "mv", "/tmp/root.crt", "/tmp/trusted.crt")
        try:
            self.once(fail=True)
            self.assertEqual(self.admin("show", "--run-id", "unknown-ca")["code"], "validation_error")
            self.assertEqual(self.counts(), "0|0|0")
        finally:
            docker("exec", self.worker, "mv", "/tmp/trusted.crt", "/tmp/root.crt")
        self.launch("overflow", limit=1000)
        self.once(fail=True)
        self.assertEqual(self.admin("show", "--run-id", "overflow")["code"], "validation_error")
        self.assertEqual(self.counts(), "0|0|0")
        self.launch("cancel")
        self.once(fail=True)
        self.assertEqual(self.state("cancel"), "cancelled")
        self.assertEqual(self.read(PENDING)["phase"], "prepared")
        self.once()
        self.assertEqual(self.counts(), "0|0|0")

    def test_02_database_source_to_csv(self):
        self.launch("file", target="write")
        self.once()
        self.assertEqual(self.state("file"), "done")
        self.assertEqual(self.read("/state/journal/file.receipt.json")["counts"], {"rows": 1000, "rejected": 1})
        self.assertEqual(self.counts(), "0|0|0")

    def test_03_permit_atomicity_and_recovery(self):
        digest = self.launch("recover")
        self.once(fail=True)
        self.assertEqual(self.state("recover"), "committing")
        self.assertEqual(self.read(PENDING)["phase"], "prepared")
        self.assertEqual(self.counts(), "0|0|0")
        # Fail the last statement after rows + receipt were written. Then
        # change the live source to prove retries use only the sealed rows.
        self.sql("ALTER TABLE pipecraft.progress ADD CONSTRAINT blocked CHECK (false); "
                 "UPDATE source_rows SET payload = 'source-changed'")
        self.once(fail=True)
        granted = self.read(PENDING)
        self.assertEqual(granted["phase"], "granted")
        self.assertEqual(self.counts(), "0|0|0")
        self.sql("ALTER TABLE pipecraft.progress DROP CONSTRAINT blocked")
        # A grant must never be redirected to another binding or schema.
        publisher = "/state/connections/publisher.db.json"
        original = docker("exec", self.worker, "cat", publisher)
        write_file(self.worker, publisher, original + "\n")
        self.once(fail=True)
        self.assertEqual(self.counts(), "0|0|0")
        write_file(self.worker, publisher, original)
        self.sql("ALTER TABLE exported ADD COLUMN unexpected text")
        self.once(fail=True)
        self.assertEqual(self.counts(), "0|0|0")
        self.sql("ALTER TABLE exported DROP COLUMN unexpected")
        self.once(fail=True)
        self.assertEqual(self.state("recover"), "committing")
        self.assertEqual(self.read(PENDING)["phase"], "published")
        self.assertEqual(self.counts(), "1000|1|1")
        self.assertEqual(self.sql("""SELECT count(*) FROM exported
            WHERE ro = 'on' AND isolation = 'repeatable read' AND tls = 'true'
              AND payload <> 'source-changed' AND id <> 2"""), "1000")
        self.assertEqual(self.sql("SELECT payload FROM exported WHERE id=1"), "café,\nปากกา '\\")
        self.assertEqual(self.sql("""SELECT r.run_id,r.output_id,r.release_sha256,r.output_sha256,
            r.row_count,p.snapshot_sha256,p.source_rows FROM pipecraft.receipts r
            JOIN pipecraft.progress p USING(run_id,output_id)"""),
            f"recover|{OUTPUT}|{digest}|{granted['output_sha256']}|1000|{granted['database']['snapshot_sha256']}|1001")
        # Restore the state immediately before a lost database COMMIT response.
        # Local receipt is absent. A conflicting remote marker blocks replay.
        write_file(self.worker, PENDING, json.dumps(granted))
        docker("exec", self.worker, "rm", "/state/journal/recover.receipt.json")
        self.sql("UPDATE pipecraft.progress SET source_rows = 99")
        self.once(fail=True)
        self.assertEqual(self.state("recover"), "committing")
        self.assertEqual(self.counts(), "1000|1|1")
        self.sql("UPDATE pipecraft.progress SET source_rows = 1001")
        self.once()
        self.assertEqual(self.state("recover"), "done")
        self.assertEqual(self.counts(), "1000|1|1")
        self.assertEqual(self.read("/state/journal/recover.receipt.json")["phase"], "published")
        self.assertEqual(docker("exec", self.worker, "ls", "-A", "/state/sealed"), "")
        docker("exec", self.control, "python", "-c", """
from pathlib import Path
records = Path("test.db").read_bytes()
for sentinel in (b'private-payload', b'publishonly', b'sourceonly', b'public.exported', b'public.source_rows'):
    assert sentinel not in records
""")

    def test_04_keyed_upsert_permissions_rollback_and_replay(self):
        self.sql("""
            CREATE TABLE public.keyed(id integer NOT NULL, payload text);
            INSERT INTO public.keyed VALUES (1,'old'), (2,'rejected'), (2000,'outside');
            GRANT SELECT, INSERT ON public.keyed TO pc_writer;
            UPDATE public.source_rows SET payload = 'incoming-' || id;
        """)
        writer = ["publisher", "public.keyed", "Upsert by key", "111", "Show error", "id"]
        query = "SELECT id, payload FROM public.source_rows ORDER BY id"

        def before():
            self.assertEqual(self.sql("SELECT string_agg(payload, ',' ORDER BY id) FROM keyed"),
                             "old,rejected,outside")
            for table in ("receipts", "progress"):
                self.assertEqual(self.sql(f"SELECT count(*) FROM pipecraft.{table} WHERE output_id = "
                                          "'db:publisher/public.keyed'"), "0")

        def reject(name, source=query):
            self.launch(name, writer=writer, query=source)
            self.once(fail=True)
            self.assertEqual(self.admin("show", "--run-id", name)["code"], "validation_error")
            before()

        self.sql("GRANT UPDATE (payload) ON keyed TO pc_writer")
        reject("no-key")
        self.sql("ALTER TABLE keyed ADD CONSTRAINT keyed_pk PRIMARY KEY (id); "
                 "REVOKE UPDATE (payload) ON keyed FROM pc_writer")
        reject("no-update")
        self.sql("GRANT UPDATE ON keyed TO pc_writer")
        reject("can-edit-key")
        self.sql("REVOKE UPDATE ON keyed FROM pc_writer; GRANT UPDATE (payload) ON keyed TO pc_writer; "
                 "GRANT DELETE ON pipecraft.receipts TO pc_writer")
        reject("mutable-evidence")
        self.sql("REVOKE DELETE ON pipecraft.receipts FROM pc_writer")
        self.sql("ALTER TABLE pipecraft.receipts DROP CONSTRAINT marker_required")
        reject("missing-progress-constraint")
        self.sql("ALTER TABLE pipecraft.receipts ADD CONSTRAINT marker_required "
                 "FOREIGN KEY (run_id,output_id) REFERENCES pipecraft.progress(run_id,output_id) "
                 "DEFERRABLE INITIALLY DEFERRED")
        # Duplicates are separated by nine batches and must be caught before a grant.
        reject("duplicate-key", "SELECT CASE WHEN id=1001 THEN 1 ELSE id END AS id, payload "
                                "FROM public.source_rows ORDER BY source_rows.id")
        reject("null-key", "SELECT NULLIF(id,1001) AS id, payload FROM public.source_rows")
        self.launch("upsert", writer=writer, query=query)
        self.once(fail=True)
        self.assertEqual(self.state("upsert"), "committing")
        pending = self.read(PENDING)
        self.assertEqual(pending["phase"], "prepared")
        self.assertEqual(pending["database"]["upsert"]["key"], "id")
        before()
        # Changing the arbiter after a lost permit reply must block publication.
        self.sql("ALTER TABLE keyed RENAME CONSTRAINT keyed_pk TO renamed_key")
        self.once(fail=True)
        granted = self.read(PENDING)
        self.assertEqual(granted["phase"], "granted")
        before()
        self.sql("ALTER TABLE keyed RENAME CONSTRAINT renamed_key TO keyed_pk; "
                 "ALTER TABLE pipecraft.progress ADD CONSTRAINT no_upsert CHECK (run_id <> 'upsert')")
        self.once(fail=True)
        before()
        self.sql("ALTER TABLE pipecraft.progress DROP CONSTRAINT no_upsert; "
                 "UPDATE source_rows SET payload = 'changed-after-grant'")
        self.once(fail=True)
        self.assertEqual(self.read(PENDING)["phase"], "published")
        self.assertEqual(self.sql("SELECT count(*) FROM keyed WHERE payload = 'incoming-' || id"), "1000")
        self.assertEqual(self.sql("SELECT count(*) FROM keyed"), "1002")
        self.assertEqual(self.sql("SELECT payload FROM keyed WHERE id IN (2, 2000) ORDER BY id"),
                         "rejected\noutside")
        original_xmin = self.sql("SELECT xmin::text FROM keyed WHERE id = 1")
        # A lost commit reply must verify the remote receipt without issuing a
        # second UPDATE, even if the destination has the same visible values.
        write_file(self.worker, PENDING, json.dumps(granted))
        docker("exec", self.worker, "rm", "/state/journal/upsert.receipt.json")
        self.once()
        self.assertEqual(self.state("upsert"), "done")
        self.assertEqual(self.sql("SELECT xmin::text FROM keyed WHERE id = 1"), original_xmin)
        self.assertEqual(self.sql("SELECT row_count,source_rows FROM pipecraft.receipts "
                                  "JOIN pipecraft.progress USING (run_id,output_id) "
                                  "WHERE run_id='upsert'"), "1000|1001")
        # A distinct approved run ID may update the same keys and record its own receipt.
        self.launch("upsert-next", writer=writer, query=query)
        self.once()
        self.assertEqual(self.state("upsert-next"), "done")
        self.assertEqual(self.sql("SELECT count(*) FROM keyed WHERE payload = 'changed-after-grant'"), "1000")
        self.assertEqual(self.sql("SELECT count(*) FROM keyed"), "1002")
        self.assertEqual(self.sql("SELECT count(*) FROM pipecraft.receipts "
                                  "WHERE output_id='db:publisher/public.keyed'"), "2")

    def test_05_composite_uuid_text_upsert_and_key_rotation(self):
        self.sql("""
            CREATE TABLE public.comp_src(tenant_code text NOT NULL, order_uuid uuid NOT NULL, payload text);
            INSERT INTO public.comp_src VALUES
                ('acme', '11111111-1111-4111-8111-111111111111', 'v1-a'),
                ('acme', '22222222-2222-4222-8222-222222222222', 'v1-b'),
                ('skip', '33333333-3333-4333-8333-333333333333', 'ignored');
            CREATE TABLE public.comp_dst(
                tenant_code text NOT NULL,
                order_uuid uuid NOT NULL,
                payload text,
                PRIMARY KEY (tenant_code, order_uuid)
            );
            INSERT INTO public.comp_dst VALUES
                ('acme', '11111111-1111-4111-8111-111111111111', 'old-a'),
                ('other', '99999999-9999-4999-8999-999999999999', 'untouched');
            GRANT SELECT ON public.comp_src TO pc_reader;
            GRANT SELECT, INSERT, UPDATE (payload) ON public.comp_dst TO pc_writer;
        """)
        writer = ["publisher", "public.comp_dst", "Upsert by key", "50", "Show error", "tenant_code, order_uuid"]
        query = "SELECT tenant_code, order_uuid, payload FROM public.comp_src ORDER BY tenant_code, order_uuid"

        def comp_state():
            return self.sql("SELECT string_agg(tenant_code || ':' || payload, ',' ORDER BY tenant_code, order_uuid) FROM public.comp_dst")

        def reject_comp(name, bad_query):
            self.launch(name, writer=writer, query=bad_query, filter_col="tenant_code", filter_val="skip")
            self.once(fail=True)
            self.assertEqual(self.admin("show", "--run-id", name)["code"], "validation_error")
            self.assertEqual(comp_state(), "acme:old-a,other:untouched")

        # Reject blank text key, malformed UUID, case-duplicate UUID, and composite duplicate before permit.
        reject_comp("comp-blank-tenant", "SELECT '' AS tenant_code, '44444444-4444-4444-8444-444444444444' AS order_uuid, 'bad' AS payload")
        reject_comp("comp-bad-uuid", "SELECT 'acme' AS tenant_code, 'not-a-uuid' AS order_uuid, 'bad' AS payload")
        reject_comp("comp-dup-uuid-case",
                    "SELECT 'acme' AS tenant_code, '11111111-1111-4111-8111-111111111111' AS order_uuid, 'a' AS payload "
                    "UNION ALL SELECT 'acme', '11111111111141118111111111111111', 'b'")
        reject_comp("comp-dup-tuple",
                    "SELECT tenant_code, order_uuid, payload FROM public.comp_src "
                    "UNION ALL SELECT tenant_code, order_uuid, payload FROM public.comp_src LIMIT 4")

        # Forced rollback under granted composite upsert leaves target untouched, then recovers cleanly.
        self.sql("ALTER TABLE pipecraft.progress ADD CONSTRAINT no_comp CHECK (run_id <> 'comp-upsert')")
        self.launch("comp-upsert", writer=writer, query=query, filter_col="tenant_code", filter_val="skip")
        self.once(fail=True)
        self.assertEqual(self.state("comp-upsert"), "committing",
                         self.admin("show", "--run-id", "comp-upsert"))
        self.assertEqual(comp_state(), "acme:old-a,other:untouched")
        self.sql("ALTER TABLE pipecraft.progress DROP CONSTRAINT no_comp")
        self.once()
        self.assertEqual(self.state("comp-upsert"), "done")
        self.assertEqual(comp_state(), "acme:v1-a,acme:v1-b,other:untouched")
        original_xmin = self.sql("SELECT xmin::text FROM public.comp_dst WHERE order_uuid = '11111111-1111-4111-8111-111111111111'")

        # Replay of completed receipt must not issue a second UPDATE (xmin stays identical).
        self.assertEqual(self.sql("SELECT row_count,source_rows FROM pipecraft.receipts "
                                  "JOIN pipecraft.progress USING (run_id,output_id) "
                                  "WHERE run_id='comp-upsert'"), "2|3")
        self.assertEqual(self.sql("SELECT xmin::text FROM public.comp_dst WHERE order_uuid = '11111111-1111-4111-8111-111111111111'"),
                         original_xmin)

        # Zero-downtime signing key rotation via `trust-keys` across CI, approver, and worker.
        docker("exec", self.ci, "pipecraft-agent", "keygen", "--private", "/tmp/release2.key", "--public", "/tmp/release2.pub")
        pub2 = docker("exec", self.ci, "base64", "/tmp/release2.pub")
        old_pub = docker("exec", self.ci, "base64", "/state/trust/release.pub")
        for node in (self.ci, self.approver, self.worker):
            docker("exec", "-i", node, "sh", "-ec", 'umask 077; base64 -d > /tmp/release2.pub', data=pub2)
            docker("exec", "-i", node, "sh", "-ec", 'umask 077; base64 -d > /tmp/release_old.pub', data=old_pub)
            keys = json.loads(docker("exec", node, "pipecraft-agent", "trust-keys",
                                     "--config", CONFIG, "--role", "release", "--action", "add",
                                     "--public", "/tmp/release2.pub"))
            self.assertEqual(keys["count"], 2)

        # During overlap window both old and new signing keys succeed.
        self.sql("UPDATE public.comp_src SET payload = 'v2-' || left(order_uuid::text, 1) WHERE tenant_code = 'acme'")
        self.launch("comp-rot-old-ok", writer=writer, query=query, filter_col="tenant_code", filter_val="skip",
                    key_path="/tmp/release.key")
        self.once()
        self.assertEqual(self.state("comp-rot-old-ok"), "done")
        self.sql("UPDATE public.comp_src SET payload = 'v3-' || left(order_uuid::text, 1) WHERE tenant_code = 'acme'")
        self.launch("comp-rot-new-ok", writer=writer, query=query, filter_col="tenant_code", filter_val="skip",
                    key_path="/tmp/release2.key")
        self.once()
        self.assertEqual(self.state("comp-rot-new-ok"), "done")
        self.assertEqual(comp_state(), "acme:v3-1,acme:v3-2,other:untouched")

        # Remove old key from approver and worker; old-signed bundle fails, new-signed succeeds.
        for node in (self.approver, self.worker):
            keys = json.loads(docker("exec", node, "pipecraft-agent", "trust-keys",
                                     "--config", CONFIG, "--role", "release", "--action", "remove",
                                     "--public", "/tmp/release_old.pub"))
            self.assertEqual(keys["count"], 1)
        self.sql("UPDATE public.comp_src SET payload = 'v4-' || left(order_uuid::text, 1) WHERE tenant_code = 'acme'")
        project_old = {
            "version": 2, "name": "Old key rejected",
            "steps": [
                {"component": "dbInput", "values": ["reader", query, "10"], "key": "source"},
                {"component": "filter", "values": ["tenant_code", "Does not equal", "skip"], "key": "keep"},
                {"component": "dbOutput", "values": writer, "key": "out"},
            ],
            "links": [{"from": "source", "to": "keep"}, {"from": "keep", "to": "out"}],
        }
        write_file(self.ci, "/tmp/project_old.json", json.dumps(project_old))
        old_digest = json.loads(docker("exec", self.ci, "pipecraft-agent", "pack", "--config", CONFIG,
                                       "--project", "/tmp/project_old.json", "--key", "/tmp/release.key"))["digest"]
        docker("exec", self.ci, "pipecraft-agent", "publish-private", "--config", CONFIG,
               "--digest", old_digest, "--from", "/state/registry/" + old_digest, "--registry-url", REGISTRY)
        docker("exec", self.approver, "pipecraft-agent", "approve", "--config", CONFIG,
               "--digest", old_digest, "--key", "/tmp/approval.key", "--registry-url", REGISTRY, fail=True)
        # Re-sign the exact same design with the new key and confirm it succeeds end-to-end.
        self.launch("comp-rot-after-drop", writer=writer, query=query, filter_col="tenant_code", filter_val="skip",
                    key_path="/tmp/release2.key")
        self.once()
        self.assertEqual(self.state("comp-rot-after-drop"), "done")
        self.assertEqual(comp_state(), "acme:v4-1,acme:v4-2,other:untouched")


if __name__ == "__main__":
    unittest.main(verbosity=2)
