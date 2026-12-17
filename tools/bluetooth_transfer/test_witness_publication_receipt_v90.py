"""PALACO v9.0 receiver-signed exact export and anti-replay regression tests."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_export_v89 import DossierExportTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO
from witness_publication_receipt_v90 import (
    initialize, sign_receipt, verify_receipt, record, inspect_record,
)

NONCE = "5" * 64


class DossierReceiptTests(unittest.TestCase):
    def setUp(self):
        self.fx = DossierExportTests(methodName="test_valid_signed_complete_history")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.recipient = Ed25519PrivateKey.generate()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.register = Path(temp.name) / "dossier-export-receipts.sqlite3"
        initialize(self.register)
        self.receipt = self.sign()

    def common(self):
        return (self.fx.bundle, self.fx.fx.pin,
                0, ZERO, ZERO, self.fx.exporter.public_key(),
                self.fx.fx.senders, self.fx.fx.receivers,
                self.fx.fx.fx.fx.roster)

    def sign(self, nonce=NONCE, recipient=None):
        return sign_receipt(*self.common()[:1], nonce, *self.common()[1:],
                            self.recipient if recipient is None else recipient)

    def verify(self, receipt=None, nonce=NONCE, receiver=None):
        common = self.common()
        return verify_receipt(
            common[0], self.receipt if receipt is None else receipt,
            nonce, *common[1:],
            self.recipient.public_key() if receiver is None else receiver)

    def store(self, receipt=None, nonce=NONCE):
        common = self.common()
        return record(self.register, common[0],
                      self.receipt if receipt is None else receipt,
                      nonce, *common[1:], self.recipient.public_key())

    def readback(self):
        return inspect_record(
            self.register, self.fx.bundle, NONCE,
            *self.common()[1:], self.recipient.public_key())

    def test_exact_export_signed_and_verified(self):
        verified = self.verify()
        self.assertEqual(verified["dossier_count"], 1)
        self.assertEqual(verified["authorization"], "DENY")

    def test_store_and_readback(self):
        self.store()
        self.assertEqual(self.readback()["status"],
                         "VERIFIED_REFERENCE_DOSSIER_RECEIPT")

    def test_duplicate_nonce_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_changed_nonce_same_history_denied(self):
        self.store()
        new_nonce = "4" * 64
        with self.assertRaises(EvidenceRejected):
            self.store(self.sign(new_nonce), new_nonce)

    def test_receipt_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="4" * 64)

    def test_unknown_receiver_denied(self):
        stranger = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.verify(receiver=stranger)

    def test_tampered_receiver_signature_denied(self):
        document = json.loads(self.receipt)
        document["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=serialize(document))

    def test_noncanonical_receiver_signature_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=self.receipt + b" ")

    def test_export_event_missing_denied(self):
        (self.fx.bundle / "dossier-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_extra_export_file_denied(self):
        (self.fx.bundle / "unexpected.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_export_file_mutated_denied(self):
        path = self.fx.bundle / "dossier-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_outer_manifest_denied(self):
        path = self.fx.bundle / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_export_symlink_denied(self):
        path = self.fx.bundle / "dossier-000001.json"
        safe = self.fx.root / "source.json"
        safe.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(safe)
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_untrusted_latest_history_denied(self):
        common = self.common()
        with self.assertRaises(EvidenceRejected):
            verify_receipt(common[0], self.receipt, NONCE, "f" * 64,
                           *common[2:], self.recipient.public_key())

    def test_replaced_receiver_receipt_denied(self):
        self.store()
        with sqlite3.connect(self.register) as connection:
            connection.execute(
                "UPDATE received_dossier_exports SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_changed_recorded_inventory_denied(self):
        self.store()
        with sqlite3.connect(self.register) as connection:
            connection.execute(
                "UPDATE received_dossier_exports SET inventory_sha256=?",
                ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_changed_recorded_receiver_denied(self):
        self.store()
        with sqlite3.connect(self.register) as connection:
            connection.execute(
                "UPDATE received_dossier_exports SET receiver_id=?",
                ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_duplicate_register_initialization_denied(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)

    def test_alternate_export_manifest_same_history_denied(self):
        self.store()
        self.fx.bundle = self.fx.root / "duplicate-export"
        new_exporter = Ed25519PrivateKey.generate()
        self.fx.exporter = new_exporter
        self.fx.export()
        alternate_receipt = self.sign("4" * 64)
        with self.assertRaises(EvidenceRejected):
            self.store(alternate_receipt, "4" * 64)


if __name__ == "__main__":
    unittest.main()
