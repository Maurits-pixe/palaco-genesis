"""v9.2 complete Ed25519 receipt-history archive export regressions."""
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_receipt_lineage_v91 import DossierReceiptLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_receipt_archive_v92 import prepare, inspect
from witness_publication_receipt_lineage_v91 import initialize as initialize_history


class ReceiptArchiveTests(unittest.TestCase):
    def setUp(self):
        self.fx = DossierReceiptLineageTests(methodName="test_empty_history")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.pin = self.fx.save()["latest_digest"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exporter = Ed25519PrivateKey.generate()
        self.bundle = self.root / "receipt-history"
        self.export()

    def export(self):
        prepare(self.bundle, self.fx.path, self.fx.pin,
                self.fx.pinned_receivers, self.exporter)

    def verify(self, head=None, exporter=None, recipients=None):
        return inspect(
            self.bundle, self.fx.pin if head is None else head,
            self.exporter.public_key() if exporter is None else exporter,
            self.fx.pinned_receivers if recipients is None else recipients)

    def resign_manifest(self, document):
        unsigned = {k: v for k, v in document.items() if k != "signature"}
        document["signature"] = base64.b64encode(
            self.exporter.sign(serialize(unsigned))).decode("ascii")
        (self.bundle / "manifest.json").write_bytes(serialize(document))

    def test_complete_receipt_history_valid(self):
        proof = self.verify()
        self.assertEqual(proof["count"], 1)
        self.assertEqual(proof["authorization"], "DENY")

    def test_empty_history_valid(self):
        empty_history = self.root / "empty.sqlite3"
        initialize_history(empty_history)
        empty = self.root / "empty"
        prepare(empty, empty_history, ZERO, self.fx.pinned_receivers,
                self.exporter)
        self.assertEqual(inspect(empty, ZERO, self.exporter.public_key(),
                                 self.fx.pinned_receivers)["count"], 0)

    def test_two_distinct_receipt_histories(self):
        source, export, nonce, history = self.fx.second()
        self.fx.pin = self.fx.save(source, export, nonce, history)["latest_digest"]
        self.bundle = self.root / "two-records"
        self.export()
        self.assertEqual(self.verify()["count"], 2)

    def test_no_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_wrong_external_latest_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_exporter_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(exporter=Ed25519PrivateKey.generate().public_key())

    def test_untrusted_recipient_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.verify(recipients={public_id(outsider): outsider})

    def test_missing_manifest_denied(self):
        (self.bundle / "manifest.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_record_denied(self):
        (self.bundle / "receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_additional_unlisted_file_denied(self):
        (self.bundle / "unlisted.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_signed_record_denied(self):
        path = self.bundle / "receipt-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_manifest_signature_denied(self):
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["signature"] = "AA=="
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_noncanonical_manifest_denied(self):
        path = self.bundle / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_history_truncation_even_with_signed_manifest_denied(self):
        path = self.bundle / "manifest.json"
        document = json.loads(path.read_bytes())
        document["count"] = 0
        document["files"] = []
        self.resign_manifest(document)
        (self.bundle / "receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_forged_historical_receiver_with_updated_event_hash_denied(self):
        path = self.bundle / "receipt-000001.json"
        doc = json.loads(path.read_bytes())
        receipt = json.loads(base64.b64decode(doc["receipt_b64"]))
        receipt["signature"] = "AA=="
        doc["receipt_b64"] = base64.b64encode(serialize(receipt)).decode("ascii")
        changed = serialize(doc)
        path.write_bytes(changed)
        manifest = json.loads((self.bundle / "manifest.json").read_bytes())
        manifest["files"][0]["sha256"] = digest(changed)
        manifest["latest_digest"] = digest(changed)
        self.resign_manifest(manifest)
        with self.assertRaises(EvidenceRejected):
            self.verify(head=digest(changed))

    def test_receipt_inventory_tamper_with_updated_hash_denied(self):
        path = self.bundle / "receipt-000001.json"
        doc = json.loads(path.read_bytes())
        doc["inventory_sha256"] = "f" * 64
        changed = serialize(doc)
        path.write_bytes(changed)
        manifest = json.loads((self.bundle / "manifest.json").read_bytes())
        manifest["files"][0]["sha256"] = digest(changed)
        manifest["latest_digest"] = digest(changed)
        self.resign_manifest(manifest)
        with self.assertRaises(EvidenceRejected):
            self.verify(head=digest(changed))

    def test_symlink_event_denied(self):
        path = self.bundle / "receipt-000001.json"
        original = self.root / "unaltered.json"
        original.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(original)
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_source_highwater_denied(self):
        self.bundle = self.root / "invalid-source"
        self.fx.pin = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_deleted_middle_event_denied(self):
        source, export, nonce, history = self.fx.second()
        self.fx.pin = self.fx.save(source, export, nonce, history)["latest_digest"]
        self.bundle = self.root / "two-records"
        self.export()
        (self.bundle / "receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()


if __name__ == "__main__":
    unittest.main()
