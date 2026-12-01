"""v9.4 complete signed archive intake history, fork and rollback regressions."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_receipt_intake_v93 import SignedArchiveIntakeTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_receipt_intake_v93 import (
    initialize as init_source, record as record_source,
)
from witness_publication_archive_lineage_v94 import initialize, append, inspect


class SignedArchiveLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = SignedArchiveIntakeTests(methodName="test_signed_full_archive_verified")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "archive-intake-history.sqlite3"
        initialize(self.path)
        self.pin = ZERO
        self.roster = {public_id(self.fx.recipient.public_key()):
                       self.fx.recipient.public_key()}

    def save(self, source=None, archive=None, nonce=NONCE,
             history=None, expected=None):
        directory, pin, exporter, recipients = self.fx.common()
        return append(
            self.path, self.fx.register if source is None else source,
            directory if archive is None else archive,
            nonce, pin if history is None else history,
            self.pin if expected is None else expected,
            exporter, recipients, self.fx.recipient.public_key(), self.roster)

    def read(self, head=None, roster=None):
        return inspect(self.path, self.pin if head is None else head,
                       self.roster if roster is None else roster)

    def second(self):
        # Extend the original signed dossier lineage, then signed v9.0
        # receiver history, then export a distinct v9.2 archive.
        hist = self.fx.fx.fx
        source, export, nonce, new_dossier_history = hist.second()
        hist.pin = hist.save(source, export, nonce, new_dossier_history)["latest_digest"]
        self.fx.fx.bundle = self.fx.fx.root / "next-dossier-export"
        self.fx.fx.export()
        from witness_publication_receipt_v90 import (
            initialize as init_v90, record as record_v90)
        source_90 = self.root / "next-v90-receipt.sqlite3"
        init_v90(source_90)
        receipt_nonce = "4" * 64
        raw_v90 = self.fx.fx.fx.fx.sign(receipt_nonce)
        # fx.fx is ReceiptArchiveTests, its fx is DossierReceiptLineageTests,
        # whose fx is DossierReceiptTests and whose common() returns v8.9.
        doc_fx = hist.fx
        raw_v90 = doc_fx.sign(receipt_nonce)
        common = doc_fx.common()
        record_v90(source_90, common[0], raw_v90, receipt_nonce,
                   *common[1:], doc_fx.recipient.public_key())
        hist.pin = hist.save(source_90, common[0], receipt_nonce,
                             common[1])["latest_digest"]
        self.fx.fx.bundle = self.fx.fx.root / "next-receipt-archive"
        self.fx.fx.export()
        newer_nonce = "2" * 64
        intake = self.root / "next-intake.sqlite3"
        init_source(intake)
        raw_intake = self.fx.sign(newer_nonce)
        _, latest, exporter, recipients = self.fx.common()
        record_source(intake, self.fx.fx.bundle, raw_intake, newer_nonce,
                      latest, exporter, recipients, self.fx.recipient.public_key())
        return intake, self.fx.fx.bundle, newer_nonce, latest

    def test_empty_history(self):
        self.assertEqual(self.read()["sequence"], 0)

    def test_one_verified_intake(self):
        self.pin = self.save()["latest_digest"]
        self.assertEqual(self.read()["sequence"], 1)
        self.assertEqual(self.read()["authorization"], "DENY")

    def test_two_independent_intakes(self):
        self.pin = self.save()["latest_digest"]
        source, archive, nonce, latest = self.second()
        self.pin = self.save(source, archive, nonce, latest)["latest_digest"]
        self.assertEqual(self.read()["sequence"], 2)

    def test_duplicate_nonce_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_stale_external_write_head_denied(self):
        self.pin = self.save()["latest_digest"]
        source, archive, nonce, latest = self.second()
        with self.assertRaises(EvidenceRejected):
            self.save(source, archive, nonce, latest, expected=ZERO)

    def test_wrong_external_read_head_denied(self):
        self.save()
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_history_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_archive_lineage")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_first_event_denied(self):
        self.pin = self.save()["latest_digest"]
        source, archive, nonce, latest = self.second()
        self.pin = self.save(source, archive, nonce, latest)["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_archive_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_mutated_event_bytes_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE received_archive_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_forged_historical_receiver_with_recomputed_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            doc = json.loads(con.execute(
                "SELECT payload FROM received_archive_lineage").fetchone()[0])
            signed = json.loads(base64.b64decode(doc["receipt_b64"]))
            signed["signature"] = "AA=="
            doc["receipt_b64"] = base64.b64encode(serialize(signed)).decode("ascii")
            altered = serialize(doc)
            con.execute("UPDATE received_archive_lineage SET payload=?,event_digest=?",
                        (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(altered))

    def test_changed_signed_inventory_even_with_new_digest_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            doc = json.loads(con.execute(
                "SELECT payload FROM received_archive_lineage").fetchone()[0])
            doc["inventory_sha256"] = "f" * 64
            altered = serialize(doc)
            con.execute("UPDATE received_archive_lineage SET payload=?,event_digest=?",
                        (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(altered))

    def test_untrusted_recipient_key_denied(self):
        self.pin = self.save()["latest_digest"]
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.read(roster={public_id(outsider): outsider})

    def test_empty_trust_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.read(roster={})

    def test_changed_source_receipt_denied(self):
        with sqlite3.connect(self.fx.register) as con:
            con.execute("UPDATE received_receipt_archives SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_missing_archived_receipt_file_denied(self):
        (self.fx.fx.bundle / "receipt-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_predecessor_hash_mutation_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE received_archive_lineage SET previous_digest=?",
                        ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_noncanonical_record_even_with_recomputed_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            original = con.execute(
                "SELECT payload FROM received_archive_lineage").fetchone()[0]
            modified = original + b" "
            con.execute("UPDATE received_archive_lineage SET payload=?,event_digest=?",
                        (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(head=digest(modified))

    def test_restored_database_detected_by_independent_head(self):
        before = self.path.read_bytes()
        self.pin = self.save()["latest_digest"]
        self.path.write_bytes(before)
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
