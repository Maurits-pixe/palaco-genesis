"""v10.1 independent signed complete archive-intake history export tests."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_receipt_history_lineage_v100 import SignedReceiptHistoryLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_receipt_history_export_v101 import prepare, inspect
from witness_publication_receipt_history_lineage_v100 import initialize as initialize_history


class SignedReceiptHistoryExportTests(unittest.TestCase):
    def setUp(self):
        self.fx = SignedReceiptHistoryLineageTests(methodName="test_empty_history_genesis")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.pin = self.fx.save()["latest_digest"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exporter = Ed25519PrivateKey.generate()
        self.bundle = self.root / "receipt-history-export-archive"
        self.export()

    def export(self):
        prepare(self.bundle, self.fx.path, self.fx.pin,
                self.fx.roster, self.exporter)

    def verify(self, head=None, exporter=None, recipients=None):
        return inspect(
            self.bundle, self.fx.pin if head is None else head,
            self.exporter.public_key() if exporter is None else exporter,
            self.fx.roster if recipients is None else recipients)

    def resign(self, doc):
        unsigned = {key: value for key, value in doc.items()
                    if key != "signature"}
        doc["signature"] = base64.b64encode(
            self.exporter.sign(serialize(unsigned))).decode("ascii")
        (self.bundle / "manifest.json").write_bytes(serialize(doc))

    def test_complete_signed_intake_history(self):
        self.assertEqual(self.verify()["count"], 1)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_empty_genesis_history(self):
        source = self.root / "empty.sqlite3"
        initialize_history(source)
        bundle = self.root / "empty-export"
        prepare(bundle, source, ZERO, self.fx.roster, self.exporter)
        self.assertEqual(inspect(bundle, ZERO, self.exporter.public_key(),
                                 self.fx.roster)["count"], 0)

    def test_two_distinct_archive_intakes(self):
        source, archive, nonce, head = self.fx.second()
        self.fx.pin = self.fx.save(source, archive, nonce, head)["latest_digest"]
        self.bundle = self.root / "two-receipt-history-events"
        self.export()
        self.assertEqual(self.verify()["count"], 2)

    def test_existing_export_not_overwritten(self):
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_wrong_external_history_anchor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_archive_exporter_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(exporter=Ed25519PrivateKey.generate().public_key())

    def test_wrong_historic_recipient_roster_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.verify(recipients={public_id(outsider): outsider})

    def test_missing_manifest_denied(self):
        (self.bundle / "manifest.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_original_intake_event_denied(self):
        (self.bundle / "history-receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_extra_unlisted_file_denied(self):
        (self.bundle / "other.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_original_event_bytes_denied(self):
        path = self.bundle / "history-receipt-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_invalid_export_signature_denied(self):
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

    def test_resigned_truncated_archive_denied_by_external_pin(self):
        doc = json.loads((self.bundle / "manifest.json").read_bytes())
        doc["count"] = 0
        doc["files"] = []
        self.resign(doc)
        (self.bundle / "history-receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_forged_historic_receiver_even_with_recomputed_hash_denied(self):
        path = self.bundle / "history-receipt-000001.json"
        event = json.loads(path.read_bytes())
        receipt = json.loads(base64.b64decode(event["receipt_b64"]))
        receipt["signature"] = "AA=="
        event["receipt_b64"] = base64.b64encode(
            serialize(receipt)).decode("ascii")
        altered = serialize(event)
        path.write_bytes(altered)
        doc = json.loads((self.bundle / "manifest.json").read_bytes())
        doc["files"][0]["sha256"] = digest(altered)
        doc["latest_digest"] = digest(altered)
        self.resign(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(head=digest(altered))

    def test_changed_signed_inventory_with_new_export_signature_denied(self):
        path = self.bundle / "history-receipt-000001.json"
        event = json.loads(path.read_bytes())
        event["inventory_sha256"] = "f" * 64
        altered = serialize(event)
        path.write_bytes(altered)
        doc = json.loads((self.bundle / "manifest.json").read_bytes())
        doc["files"][0]["sha256"] = digest(altered)
        doc["latest_digest"] = digest(altered)
        self.resign(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(head=digest(altered))

    def test_symlink_historical_event_denied(self):
        path = self.bundle / "history-receipt-000001.json"
        original = self.root / "trusted-intake.json"
        original.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(original)
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_stale_source_highwater_rejected_during_export(self):
        self.bundle = self.root / "stale-source"
        self.fx.pin = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_missing_earlier_event_in_two_event_export_denied(self):
        source, archive, nonce, head = self.fx.second()
        self.fx.pin = self.fx.save(source, archive, nonce, head)["latest_digest"]
        self.bundle = self.root / "two-receipt-history-events"
        self.export()
        (self.bundle / "history-receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()


if __name__ == "__main__":
    unittest.main()
