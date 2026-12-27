"""Private worker evidence checks. No service or live worker volume is used."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import reconcile_inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for folder in ("journal", "output", "sealed"):
            (self.root / folder).mkdir()
        (self.root / ".agent.lock").touch()
        (self.root / "volume.id").write_text("a"*32)
        self.config = {"agent": "node1", "scope": {"tenant": "demo", "environment": "qa", "pool": "finance",
                                                  "binding": "v1"}, "endpoint": "https://control",
                       "dev_loopback": False, "allow_db": False}
        self.write("agent.json", self.config)
        self.record = {"agent": "node1", "volume": "a"*32, "scope": self.config["scope"],
                       "authority": self.config["endpoint"], "file": "private-name.csv", "seal": "2"*32,
                       "job": {"run_id": "orders", "binding": "v1", "runtime": "csv-v1", "attempt": 2,
                               "digest": "e"*64, "lease_seconds": 60},
                       "output_sha256": hashlib.sha256(b"private-row").hexdigest(),
                       "counts": {"rows": 10, "rejected": 1}, "phase": "published"}
        self.id = "b"*32

    def write(self, path, data):
        (self.root / path).write_text(json.dumps(data), encoding="utf-8")

    def test_csv_export_with_interrupted_receipt_write(self):
        output = self.root / "output/orders/private-name.csv"
        output.parent.mkdir()
        output.write_bytes(b"private-row")
        self.write("journal/orders.receipt.json", self.record)
        self.write("journal/pending.json", dict(self.record, phase="granted"))
        report = reconcile_inventory.collect(self.root, self.id)
        self.assertEqual(report["records"], [{"run_id": "orders", "binding": "v1", "attempt": 2,
                                              "digest": "e"*64, "phase": "published", "runtime": "csv-v1"}])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn(self.record["output_sha256"], json.dumps(report))
        output.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            reconcile_inventory.collect(self.root, self.id)
        output.unlink()
        with self.assertRaises(ValueError):
            reconcile_inventory.collect(self.root, self.id)

    def test_ungranted_seal_and_orphaned_output(self):
        folder = self.root / "output/orders"
        folder.mkdir()
        self.write("journal/pending.json", dict(self.record, phase="prepared"))
        (self.root / "sealed" / self.record["seal"]).write_bytes(b"private-row")
        summary = reconcile_inventory.collect(self.root, self.id)
        self.assertEqual(summary["records"][0]["phase"], "prepared")
        orphan = self.root / "output/unknown"
        orphan.mkdir()
        (orphan / "private.csv").touch()
        with self.assertRaises(ValueError):
            reconcile_inventory.collect(self.root, self.id)

    def test_database_evidence_remains_local_and_must_match(self):
        self.write("agent.json", dict(self.config, allow_db=True))
        job = dict(self.record["job"], runtime="db-v1")
        proof = dict(installation="installation", snapshot_sha256="1"*64, source_rows=11)
        receipt = dict(self.record, job=job, file="db:private/target", database=proof)
        self.write("journal/orders.receipt.json", receipt)
        record = {"run_id": "orders", "output_id": receipt["file"], "binding": "v1",
                  "release_sha256": job["digest"], "output_sha256": receipt["output_sha256"],
                  "row_count": 10, "installation_id": proof["installation"],
                  "snapshot_sha256": proof["snapshot_sha256"], "source_rows": 11}
        path = self.root / "database.json"
        self.write(path, [record])
        summary = reconcile_inventory.collect(self.root, self.id, path)
        self.assertEqual(summary["records"][0]["runtime"], "db-v1")
        self.assertNotIn("private", json.dumps(summary))
        for rows in ([record, record], [dict(record, installation_id="changed")],
                     [dict(record, source_rows=0)], []):
            self.write(path, rows)
            with self.assertRaises(ValueError):
                reconcile_inventory.collect(self.root, self.id, path)
        with self.assertRaises(ValueError):
            reconcile_inventory.collect(self.root, self.id)
