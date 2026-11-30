"""v9.3 exact signed receipt-archive intake and anti-replay regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_receipt_archive_v92 import ReceiptArchiveTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO
from witness_publication_receipt_intake_v93 import (
    initialize, sign_receipt, verify_receipt, record, inspect_record,
)

NONCE = "3" * 64


class SignedArchiveIntakeTests(unittest.TestCase):
    def setUp(self):
        self.fx = ReceiptArchiveTests(methodName="test_complete_receipt_history_valid")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.recipient = Ed25519PrivateKey.generate()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.register = Path(temp.name) / "signed-archive-intake.sqlite3"
        initialize(self.register)
        self.receipt = self.sign()

    def common(self):
        return (self.fx.bundle, self.fx.fx.pin,
                self.fx.exporter.public_key(), self.fx.fx.pinned_receivers)

    def sign(self, nonce=NONCE, recipient=None):
        directory, head, exporter, history = self.common()
        return sign_receipt(directory, nonce, head, exporter, history,
                            self.recipient if recipient is None else recipient)

    def verify(self, receipt=None, nonce=NONCE, head=None, exporter=None,
               recipient=None, history=None):
        directory, latest, key, receivers = self.common()
        return verify_receipt(
            directory, self.receipt if receipt is None else receipt,
            nonce, latest if head is None else head,
            key if exporter is None else exporter,
            receivers if history is None else history,
            self.recipient.public_key() if recipient is None else recipient)

    def store(self, receipt=None, nonce=NONCE):
        return record(self.register, self.fx.bundle,
                      self.receipt if receipt is None else receipt,
                      nonce, *self.common()[1:], self.recipient.public_key())

    def readback(self):
        return inspect_record(self.register, self.fx.bundle, NONCE,
                              *self.common()[1:], self.recipient.public_key())

    def test_signed_full_archive_verified(self):
        result = self.verify()
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_stored_archive_receipt_readback(self):
        self.store()
        self.assertEqual(self.readback()["status"],
                         "VERIFIED_REFERENCE_SIGNED_ARCHIVE_RECEIPT")

    def test_duplicate_nonce_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_different_nonce_same_history_denied(self):
        self.store()
        nonce = "4" * 64
        with self.assertRaises(EvidenceRejected):
            self.store(self.sign(nonce), nonce)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="4" * 64)

    def test_untrusted_receiving_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(recipient=Ed25519PrivateKey.generate().public_key())

    def test_untrusted_exporter_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(exporter=Ed25519PrivateKey.generate().public_key())

    def test_wrong_external_history_anchor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_untrusted_historic_recipient_roster_denied(self):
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

    def test_missing_original_archive_file_denied(self):
        (self.fx.bundle / "receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_original_archive_file_denied(self):
        path = self.fx.bundle / "receipt-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_extra_original_archive_file_denied(self):
        (self.fx.bundle / "unlisted.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_original_manifest_denied(self):
        path = self.fx.bundle / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_altered_saved_receipt_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_receipt_archives SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_altered_saved_inventory_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_receipt_archives SET inventory_sha256=?",
                       ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_altered_saved_receiver_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE received_receipt_archives SET receiver_id=?",
                       ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_resigned_archive_same_history_denied(self):
        self.store()
        self.fx.bundle = self.fx.root / "resigned-history-archive"
        self.fx.exporter = Ed25519PrivateKey.generate()
        self.fx.export()
        with self.assertRaises(EvidenceRejected):
            self.store(self.sign("4" * 64), "4" * 64)

    def test_existing_register_not_overwritten(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)


if __name__ == "__main__":
    unittest.main()
