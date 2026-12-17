"""v8.3 full evidence archive and receiver-side historical replay tests."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_receipt_lineage_v82 import ReceiptLineageTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_complete_archive_v83 import prepare, inspect
from witness_continuity_v63 import serialize, public_id


class CompleteArchiveTests(unittest.TestCase):
    def setUp(self):
        self.fx = ReceiptLineageTests(methodName="test_empty_journal")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.pin = self.fx.append()["latest_digest"]
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.archive = self.root / "archive"
        self.archive_signer = Ed25519PrivateKey.generate()
        self.bundles = {NONCE: self.fx.fx.fx.bundle}
        first_exporter = self.fx.fx.fx.exporter.public_key()
        self.exporters = {public_id(first_exporter): first_exporter}
        self.export()

    def export(self):
        prepare(self.archive, self.fx.journal, self.fx.pin, self.bundles,
                self.archive_signer, self.exporters,
                self.fx.fx.fx.fx.senders, self.fx.fx.fx.fx.receivers,
                self.fx.recipients)

    def receive(self, latest=None, signer=None):
        return inspect(
            self.archive, self.fx.pin if latest is None else latest,
            self.archive_signer.public_key() if signer is None else signer,
            self.exporters,
            self.fx.fx.fx.fx.senders, self.fx.fx.fx.fx.receivers,
            self.fx.recipients)

    def test_full_original_bundle_verified(self):
        result = self.receive()
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_two_distinct_original_bundles(self):
        other, nonce = self.fx.additional()
        self.fx.pin = self.fx.append(other, nonce)["latest_digest"]
        self.bundles[nonce] = other.fx.bundle
        second_exporter = other.fx.exporter.public_key()
        self.exporters[public_id(second_exporter)] = second_exporter
        self.fx.fx.fx.fx.senders.update(other.fx.fx.senders)
        self.fx.fx.fx.fx.receivers.update(other.fx.fx.receivers)
        self.archive = self.root / "two-bundles"
        self.export()
        self.assertEqual(self.receive()["count"], 2)

    def test_no_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_missing_bundle_directory(self):
        import shutil
        shutil.rmtree(self.archive / "receipt-000001" / "bundle")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_removed_original_manifest(self):
        (self.archive / "receipt-000001" / "bundle" / "manifest.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_removed_original_entry(self):
        (self.archive / "receipt-000001" / "bundle" / "entry-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_modified_original_entry(self):
        path = self.archive / "receipt-000001" / "bundle" / "entry-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_extra_original_file(self):
        (self.archive / "receipt-000001" / "bundle" / "unexpected.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_modified_signed_receipt_in_event(self):
        path = self.archive / "receipt-000001" / "event.json"
        doc = json.loads(path.read_bytes())
        doc["receipt_b64"] = "AA=="
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_removed_history_entry(self):
        import shutil
        shutil.rmtree(self.archive / "receipt-000001")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_external_rollback_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(latest="f" * 64)

    def test_unpinned_archive_exporter_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(signer=Ed25519PrivateKey.generate().public_key())

    def test_archive_signature_tamper(self):
        path = self.archive / "archive-manifest.json"
        doc = json.loads(path.read_bytes())
        doc["signature"] = "AA=="
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_extra_archive_directory_denied(self):
        (self.archive / "receipt-000002").mkdir()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_changed_original_source_refused(self):
        source = self.fx.fx.fx.bundle / "entry-000001.json"
        source.write_bytes(source.read_bytes() + b" ")
        self.archive = self.root / "changed-source"
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_missing_original_mapping_refused(self):
        self.archive = self.root / "incomplete"
        self.bundles = {}
        with self.assertRaises(EvidenceRejected):
            self.export()


if __name__ == "__main__":
    unittest.main()
