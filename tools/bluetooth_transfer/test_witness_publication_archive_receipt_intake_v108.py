"""PALACO v10.8 exact signed intake-export receipt and anti-replay regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_export_v107 import SignedArchiveReceiptExportTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO
from witness_publication_archive_receipt_intake_v108 import (
    initialize, sign_receipt, verify_receipt, record, inspect_record,
)

NONCE = "9" * 64


class SignedArchiveReceiptIntakeTests(unittest.TestCase):
    def setUp(self):
        self.fx = SignedArchiveReceiptExportTests(methodName="test_complete_signed_intake_history")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.receiver = Ed25519PrivateKey.generate()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.register = Path(tmp.name) / "signed-v108-receipt-intake.sqlite3"
        initialize(self.register)
        self.receipt = self.sign()

    def common(self):
        return (self.fx.bundle, self.fx.fx.pin,
                self.fx.exporter.public_key(), self.fx.fx.roster)

    def sign(self, nonce=NONCE):
        directory, head, exporter, roster = self.common()
        return sign_receipt(directory, nonce, head, exporter,
                            roster, self.receiver)

    def verify(self, receipt=None, nonce=NONCE, head=None,
               exporter=None, recipient=None, history=None):
        directory, latest, key, roster = self.common()
        return verify_receipt(
            directory, self.receipt if receipt is None else receipt,
            nonce, latest if head is None else head,
            key if exporter is None else exporter,
            roster if history is None else history,
            self.receiver.public_key() if recipient is None else recipient)

    def store(self, receipt=None, nonce=NONCE):
        directory, head, key, roster = self.common()
        return record(self.register, directory,
                      self.receipt if receipt is None else receipt,
                      nonce, head, key, roster, self.receiver.public_key())

    def readback(self):
        return inspect_record(self.register, *self.common()[:1], NONCE,
                              *self.common()[1:], self.receiver.public_key())

    def test_signed_full_export_verified(self):
        proof = self.verify()
        self.assertEqual(proof["count"], 1)
        self.assertEqual(proof["authorization"], "DENY")

    def test_stored_export_receipt_readback(self):
        self.store()
        self.assertEqual(self.readback()["status"],
                         "VERIFIED_REFERENCE_SIGNED_ARCHIVE_RECEIPT_HISTORY_INTAKE")

    def test_duplicate_nonce_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_different_nonce_same_history_denied(self):
        self.store()
        nonce = "3" * 64
        with self.assertRaises(EvidenceRejected):
            self.store(self.sign(nonce), nonce)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="3" * 64)

    def test_wrong_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(recipient=Ed25519PrivateKey.generate().public_key())

    def test_wrong_exporter_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(exporter=Ed25519PrivateKey.generate().public_key())

    def test_wrong_external_highwater_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_missing_historical_recipient_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(history={})

    def test_forged_receipt_signature_denied(self):
        document = json.loads(self.receipt)
        document["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=serialize(document))

    def test_noncanonical_receiver_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=self.receipt + b" ")

    def test_missing_original_record_denied(self):
        (self.fx.bundle / "archive-receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_original_record_denied(self):
        file = self.fx.bundle / "archive-receipt-000001.json"
        file.write_bytes(file.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_extra_original_record_denied(self):
        (self.fx.bundle / "other.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_original_manifest_denied(self):
        file = self.fx.bundle / "manifest.json"
        file.write_bytes(file.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_saved_receipt_tampering_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_verified_archive_receipt_history_exports SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_saved_inventory_tampering_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_verified_archive_receipt_history_exports SET inventory_sha256=?",
                       ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_saved_receiver_tampering_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_verified_archive_receipt_history_exports SET receiver_id=?",
                       ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_resigned_archive_same_history_denied(self):
        self.store()
        self.fx.bundle = self.fx.root / "resigned-intake-history"
        self.fx.exporter = Ed25519PrivateKey.generate()
        self.fx.export()
        with self.assertRaises(EvidenceRejected):
            self.store(self.sign("3" * 64), "3" * 64)

    def test_existing_register_not_overwritten(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)


if __name__ == "__main__":
    unittest.main()
