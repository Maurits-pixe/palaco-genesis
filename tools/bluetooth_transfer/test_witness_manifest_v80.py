"""v8.0 signed transfer manifest and independent receiver negative cases."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_handoff_lineage_v79 import HandoffLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_manifest_v80 import prepare, inspect_bundle


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.fx = HandoffLineageTests(methodName="test_empty_lineage_anchored_to_zero")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.pin = self.fx.record()["latest_digest"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.bundle = Path(temp.name) / "transfer-bundle"
        self.exporter = Ed25519PrivateKey.generate()
        self.export()

    def export(self):
        prepare(self.bundle, self.fx.path, self.fx.pin,
                self.fx.senders, self.fx.receivers, self.exporter)

    def receive(self, latest=None, exporter=None):
        return inspect_bundle(
            self.bundle, self.fx.pin if latest is None else latest,
            self.exporter.public_key() if exporter is None else exporter,
            self.fx.senders, self.fx.receivers)

    def test_valid_independent_manifest(self):
        result = self.receive()
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_empty_genesis_manifest(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        empty = Path(temp.name) / "empty"
        from witness_manifest_v80 import ZERO
        from witness_handoff_lineage_v79 import initialize
        fresh = Path(temp.name) / "fresh.sqlite3"
        initialize(fresh)
        prepare(empty, fresh, ZERO, self.fx.senders, self.fx.receivers,
                self.exporter)
        self.assertEqual(inspect_bundle(
            empty, ZERO, self.exporter.public_key(),
            self.fx.senders, self.fx.receivers)["count"], 0)

    def test_two_history_records(self):
        other, identity = self.fx.additional()
        self.fx.pin = self.fx.record(other, identity)["latest_digest"]
        # A previous export cannot silently be overwritten.
        with self.assertRaises(EvidenceRejected):
            self.export()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.bundle = Path(temp.name) / "new-bundle"
        self.export()
        self.assertEqual(self.receive()["count"], 2)

    def test_wrong_external_lineage_head(self):
        with self.assertRaises(EvidenceRejected):
            self.receive("f" * 64)

    def test_wrong_exporter_key(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(exporter=Ed25519PrivateKey.generate().public_key())

    def test_missing_entry(self):
        (self.bundle / "entry-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_added_extra_file(self):
        (self.bundle / "unexpected.txt").write_text("unauthorized")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_mutated_entry_bytes(self):
        path = self.bundle / "entry-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_changed_manifest_count(self):
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["count"] = 0
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_manifest_signature_tamper(self):
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["signature"] = "AA=="
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_historical_signature_remains_required(self):
        path = self.bundle / "entry-000001.json"
        doc = json.loads(path.read_bytes())
        doc["acknowledgment"] = "AA=="
        mutated = serialize(doc)
        path.write_bytes(mutated)
        # Even a newly signed manifest from this exporter must not promote
        # an invalid embedded acknowledgement to trusted evidence.
        from witness_manifest_v80 import unsigned_manifest, digest
        manifest = unsigned_manifest([(1, mutated)], digest(mutated),
                                     self.exporter.public_key())
        import base64
        manifest["signature"] = base64.b64encode(
            self.exporter.sign(serialize(manifest))).decode("ascii")
        (self.bundle / "manifest.json").write_bytes(serialize(manifest))
        with self.assertRaises(EvidenceRejected):
            self.receive(latest=digest(mutated))

    def test_symlink_record_rejected(self):
        path = self.bundle / "entry-000001.json"
        elsewhere = self.bundle.parent / "staged.json"
        elsewhere.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(elsewhere)
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_duplicate_manifest_key_rejected(self):
        path = self.bundle / "manifest.json"
        data = path.read_bytes()
        path.write_bytes(data.replace(
            b'"authorization":"DENY"',
            b'"authorization":"DENY","authorization":"ALLOW"'))
        with self.assertRaises(EvidenceRejected):
            self.receive()


if __name__ == "__main__":
    unittest.main()
