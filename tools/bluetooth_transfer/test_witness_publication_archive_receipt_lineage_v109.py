"""v10.9 hash-linked signed export receipt history and rollback regressions."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_intake_v108 import SignedArchiveReceiptIntakeTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_intake_v108 import (
    initialize as source_initialize, record as source_record,
)
from witness_publication_archive_receipt_lineage_v109 import initialize, append, inspect


class SignedArchiveReceiptLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = SignedArchiveReceiptIntakeTests(methodName="test_signed_full_export_verified")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "signed-archive-receipt-history-v109.sqlite3"
        initialize(self.path)
        self.pin = ZERO
        self.roster = {public_id(self.fx.receiver.public_key()):
                       self.fx.receiver.public_key()}

    def save(self, source=None, archive=None, nonce=NONCE, history=None, expected=None):
        directory, pin, exporter, recipients = self.fx.common()
        return append(
            self.path, self.fx.register if source is None else source,
            directory if archive is None else archive,
            nonce, pin if history is None else history,
            self.pin if expected is None else expected,
            exporter, recipients, self.fx.receiver.public_key(),
            self.roster)

    def read(self, head=None, roster=None):
        return inspect(self.path, self.pin if head is None else head,
                       self.roster if roster is None else roster)

    def second(self):
        # Extend v10.6 signed history, export the second v10.7 archive,
        # and register a different v10.8 recipient-signed acknowledgment.
        hist = self.fx.fx.fx
        source, archive, nonce, history = hist.second()
        hist.pin = hist.save(source, archive, nonce,
                             history)["latest_digest"]
        self.fx.fx.bundle = self.fx.fx.root / "second-v107-archive-receipts"
        self.fx.fx.export()
        next_nonce = "a" * 64
        next_receipt = self.fx.sign(next_nonce)
        register = self.root / "second-v108-register.sqlite3"
        source_initialize(register)
        directory, head, exporter, recipients = self.fx.common()
        source_record(register, directory, next_receipt, next_nonce,
                      head, exporter, recipients,
                      self.fx.receiver.public_key())
        return register, directory, next_nonce, head

    def test_empty_history_genesis(self):
        self.assertEqual(self.read()["sequence"], 0)

    def test_valid_history_and_original_signature(self):
        self.pin = self.save()["latest_digest"]
        result = self.read()
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_two_distinct_original_signed_receipts(self):
        self.pin = self.save()["latest_digest"]
        source, directory, nonce, head = self.second()
        self.pin = self.save(source, directory, nonce, head)["latest_digest"]
        self.assertEqual(self.read()["sequence"], 2)

    def test_duplicate_nonce_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_stale_independent_write_head_denied(self):
        self.pin = self.save()["latest_digest"]
        source, directory, nonce, head = self.second()
        with self.assertRaises(EvidenceRejected):
            self.save(source, directory, nonce, head, expected=ZERO)

    def test_stale_independent_read_head_denied(self):
        self.save()
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_all_recorded_history_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_verified_archive_receipt_intake_lineage")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_deleted_first_of_two_entries_denied(self):
        self.pin = self.save()["latest_digest"]
        source, directory, nonce, head = self.second()
        self.pin = self.save(source, directory, nonce, head)["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_verified_archive_receipt_intake_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_modified_stored_event_bytes_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE received_verified_archive_receipt_intake_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_forged_historic_recipient_even_after_new_digest_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            event = json.loads(con.execute(
                "SELECT payload FROM received_verified_archive_receipt_intake_lineage").fetchone()[0])
            signed = json.loads(base64.b64decode(event["receipt_b64"]))
            signed["signature"] = "AA=="
            event["receipt_b64"] = base64.b64encode(serialize(signed)).decode("ascii")
            altered = serialize(event)
            con.execute(
                "UPDATE received_verified_archive_receipt_intake_lineage SET payload=?,event_digest=?",
                (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(altered))

    def test_forged_signed_inventory_even_after_new_digest_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            event = json.loads(con.execute(
                "SELECT payload FROM received_verified_archive_receipt_intake_lineage").fetchone()[0])
            event["inventory_sha256"] = "f" * 64
            altered = serialize(event)
            con.execute(
                "UPDATE received_verified_archive_receipt_intake_lineage SET payload=?,event_digest=?",
                (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(altered))

    def test_untrusted_recipient_key_denied(self):
        self.pin = self.save()["latest_digest"]
        other = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.read(roster={public_id(other): other})

    def test_empty_independent_recipient_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.read(roster={})

    def test_source_receipt_mutation_denied(self):
        with sqlite3.connect(self.fx.register) as con:
            con.execute("UPDATE received_verified_archive_receipt_history_exports SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_missing_original_export_file_denied(self):
        (self.fx.fx.bundle / "archive-receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_predecessor_hash_changed_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute(
                "UPDATE received_verified_archive_receipt_intake_lineage SET previous_digest=?",
                ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_noncanonical_record_even_after_new_digest_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            original = con.execute(
                "SELECT payload FROM received_verified_archive_receipt_intake_lineage").fetchone()[0]
            modified = original + b" "
            con.execute(
                "UPDATE received_verified_archive_receipt_intake_lineage SET payload=?,event_digest=?",
                (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(modified))

    def test_database_restore_detected_by_independent_head(self):
        old = self.path.read_bytes()
        self.pin = self.save()["latest_digest"]
        self.path.write_bytes(old)
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
