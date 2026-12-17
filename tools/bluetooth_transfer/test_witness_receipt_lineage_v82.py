"""v8.2 receiver-receipt lineage: signed historical chain and rollback tests."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_bundle_receipt_v81 import BundleReceiptTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_receipt_lineage_v82 import initialize, append, inspect


class ReceiptLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = BundleReceiptTests(methodName="test_signed_inventory_verified")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.record()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.journal = Path(folder.name) / "receipt-lineage.sqlite3"
        initialize(self.journal)
        self.pin = ZERO
        self.recipients = {
            public_id(self.fx.recipient.public_key()): self.fx.recipient.public_key()}

    def append(self, fx=None, nonce=NONCE, expected=None):
        fx = fx or self.fx
        return append(self.journal, fx.register, fx.fx.bundle, nonce,
                      fx.fx.fx.pin, self.pin if expected is None else expected,
                      fx.fx.exporter.public_key(), fx.fx.fx.senders,
                      fx.fx.fx.receivers, fx.recipient.public_key(),
                      self.recipients)

    def check(self, pin=None, recipients=None):
        return inspect(self.journal, self.pin if pin is None else pin,
                       self.recipients if recipients is None else recipients)

    def additional(self):
        other = BundleReceiptTests(methodName="test_signed_inventory_verified")
        other.setUp()
        self.addCleanup(other.doCleanups)
        new_nonce = "8" * 64
        other.receipt = other.sign(new_nonce)
        other.record(nonce=new_nonce)
        identity = public_id(other.recipient.public_key())
        self.recipients[identity] = other.recipient.public_key()
        return other, new_nonce

    def test_empty_journal(self):
        self.assertEqual(self.check()["sequence"], 0)

    def test_one_verifiable_receiver_receipt(self):
        self.pin = self.append()["latest_digest"]
        self.assertEqual(self.check()["sequence"], 1)
        self.assertEqual(self.check()["authorization"], "DENY")

    def test_two_distinct_receipt_histories(self):
        self.pin = self.append()["latest_digest"]
        other, nonce = self.additional()
        self.pin = self.append(other, nonce)["latest_digest"]
        self.assertEqual(self.check()["sequence"], 2)

    def test_replayed_receipt_denied(self):
        self.pin = self.append()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_stale_external_head_on_append_denied(self):
        self.pin = self.append()["latest_digest"]
        other, nonce = self.additional()
        with self.assertRaises(EvidenceRejected):
            self.append(other, nonce, expected=ZERO)

    def test_stale_external_head_on_read_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_deleted_receipt_denied(self):
        self.pin = self.append()["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            db.execute("DELETE FROM receipt_lineage")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_deleted_middle_generation_denied(self):
        self.pin = self.append()["latest_digest"]
        other, nonce = self.additional()
        self.pin = self.append(other, nonce)["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            db.execute("DELETE FROM receipt_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_changed_event_bytes_denied(self):
        self.pin = self.append()["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            db.execute("UPDATE receipt_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_forged_embedded_signature_denied_with_recomputed_event_hash(self):
        self.pin = self.append()["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            raw = db.execute("SELECT payload FROM receipt_lineage").fetchone()[0]
            doc = json.loads(raw)
            receipt = json.loads(base64.b64decode(doc["receipt_b64"]))
            receipt["signature"] = "AA=="
            doc["receipt_b64"] = base64.b64encode(serialize(receipt)).decode("ascii")
            changed = serialize(doc)
            db.execute("UPDATE receipt_lineage SET payload=?,event_digest=?",
                       (changed, digest(changed)))
        with self.assertRaises(EvidenceRejected):
            self.check(pin=digest(changed))

    def test_wrong_recipient_roster_denied(self):
        self.pin = self.append()["latest_digest"]
        stranger = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.check(recipients={public_id(stranger): stranger})

    def test_invalid_recipient_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.check(recipients={})

    def test_source_register_mutation_denied(self):
        with sqlite3.connect(self.fx.register) as db:
            db.execute("UPDATE receipts SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_missing_bundle_file_denied(self):
        (self.fx.fx.bundle / "entry-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_previous_digest_mutation_denied(self):
        self.pin = self.append()["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            db.execute("UPDATE receipt_lineage SET previous_digest=?", ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_noncanonical_record_denied(self):
        self.pin = self.append()["latest_digest"]
        with sqlite3.connect(self.journal) as db:
            raw = db.execute("SELECT payload FROM receipt_lineage").fetchone()[0]
            changed = raw + b" "
            db.execute("UPDATE receipt_lineage SET payload=?,event_digest=?",
                       (changed, digest(changed)))
        with self.assertRaises(EvidenceRejected):
            self.check(pin=digest(changed))

    def test_new_journal_must_not_overwrite_existing(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.journal)

    def test_whole_db_restore_detected_if_external_anchor_retained(self):
        previous = self.journal.read_bytes()
        self.pin = self.append()["latest_digest"]
        self.journal.write_bytes(previous)
        with self.assertRaises(EvidenceRejected):
            self.check()


if __name__ == "__main__":
    unittest.main()
