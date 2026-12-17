"""v8.1 receiver-bound manifest inventory and anti-replay regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_manifest_v80 import ManifestTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_bundle_receipt_v81 import (
    initialize, sign_receipt, verify_receipt, record, inspect_record,
)

NONCE = "9" * 64


class BundleReceiptTests(unittest.TestCase):
    def setUp(self):
        self.fx = ManifestTests(methodName="test_valid_independent_manifest")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.recipient = Ed25519PrivateKey.generate()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.register = Path(temp.name) / "receiver-intake.sqlite3"
        initialize(self.register)
        self.receipt = self.sign()

    def sign(self, nonce=NONCE, recipient=None):
        return sign_receipt(
            self.fx.bundle, nonce, self.fx.fx.pin,
            self.fx.exporter.public_key(), self.fx.fx.senders,
            self.fx.fx.receivers, recipient or self.recipient)

    def verify(self, receipt=None, nonce=NONCE, recipient=None):
        return verify_receipt(
            self.fx.bundle, self.receipt if receipt is None else receipt,
            nonce, self.fx.fx.pin, self.fx.exporter.public_key(),
            self.fx.fx.senders, self.fx.fx.receivers,
            (recipient or self.recipient).public_key())

    def record(self, receipt=None, nonce=NONCE):
        return record(
            self.register, self.fx.bundle,
            self.receipt if receipt is None else receipt,
            nonce, self.fx.fx.pin, self.fx.exporter.public_key(),
            self.fx.fx.senders, self.fx.fx.receivers,
            self.recipient.public_key())

    def test_signed_inventory_verified(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_REFERENCE_RECEIPT")
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(result["count"], 1)

    def test_record_and_readback(self):
        self.assertEqual(self.record()["authorization"], "DENY")
        self.assertEqual(inspect_record(
            self.register, self.fx.bundle, NONCE, self.fx.fx.pin,
            self.fx.exporter.public_key(), self.fx.fx.senders,
            self.fx.fx.receivers, self.recipient.public_key())["count"], 1)

    def test_duplicate_nonce_denied(self):
        self.record()
        with self.assertRaises(EvidenceRejected):
            self.record()

    def test_new_nonce_same_manifest_denied(self):
        self.record()
        other = "8" * 64
        with self.assertRaises(EvidenceRejected):
            self.record(receipt=self.sign(other), nonce=other)

    def test_wrong_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(recipient=Ed25519PrivateKey.generate())

    def test_receipt_bound_to_nonce(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="8" * 64)

    def test_modified_signature_denied(self):
        doc = json.loads(self.receipt)
        doc["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=serialize(doc))

    def test_noncanonical_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=self.receipt + b" ")

    def test_manifest_modified_after_receipt_denied(self):
        path = self.fx.bundle / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_inventory_file_missing_denied(self):
        (self.fx.bundle / "entry-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_unexpected_file_denied(self):
        (self.fx.bundle / "unlisted.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_replacement_manifest_and_different_inventory_denied(self):
        import base64
        from witness_manifest_v80 import unsigned_manifest
        from witness_handoff_lineage_v79 import digest
        path = self.fx.bundle / "entry-000001.json"
        data = path.read_bytes() + b" "
        path.write_bytes(data)
        doc = unsigned_manifest([(1, data)], self.fx.fx.pin,
                                self.fx.exporter.public_key())
        doc["signature"] = base64.b64encode(
            self.fx.exporter.sign(serialize(doc))).decode("ascii")
        (self.fx.bundle / "manifest.json").write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_stored_receipt_mutation_denied(self):
        self.record()
        with sqlite3.connect(self.register) as connection:
            connection.execute("UPDATE receipts SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            inspect_record(
                self.register, self.fx.bundle, NONCE, self.fx.fx.pin,
                self.fx.exporter.public_key(), self.fx.fx.senders,
                self.fx.fx.receivers, self.recipient.public_key())

    def test_stored_inventory_mutation_denied(self):
        self.record()
        with sqlite3.connect(self.register) as connection:
            connection.execute("UPDATE receipts SET inventory_sha256=?", ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            inspect_record(
                self.register, self.fx.bundle, NONCE, self.fx.fx.pin,
                self.fx.exporter.public_key(), self.fx.fx.senders,
                self.fx.fx.receivers, self.recipient.public_key())

    def test_untrusted_lineage_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            verify_receipt(
                self.fx.bundle, self.receipt, NONCE, "f" * 64,
                self.fx.exporter.public_key(), self.fx.fx.senders,
                self.fx.fx.receivers, self.recipient.public_key())

    def test_register_no_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)


if __name__ == "__main__":
    unittest.main()
