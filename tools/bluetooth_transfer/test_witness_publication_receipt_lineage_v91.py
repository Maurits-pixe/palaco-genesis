"""v9.1 signed export receipt history, replay and rollback regressions."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_receipt_v90 import DossierReceiptTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_receipt_v90 import (
    initialize as initialize_source, record as record_source,
)
from witness_publication_receipt_lineage_v91 import initialize, append, inspect


class DossierReceiptLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = DossierReceiptTests(methodName="test_exact_export_signed_and_verified")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "signed-receipt-history.sqlite3"
        initialize(self.path)
        self.pin = ZERO
        self.pinned_receivers = {
            public_id(self.fx.recipient.public_key()):
            self.fx.recipient.public_key()}

    def save(self, source=None, export=None, nonce=NONCE, history=None, expected=None):
        common = self.fx.common()
        return append(
            self.path, self.fx.register if source is None else source,
            common[0] if export is None else export, nonce,
            common[1] if history is None else history,
            self.pin if expected is None else expected,
            *common[2:], self.fx.recipient.public_key(),
            self.pinned_receivers)

    def read(self, latest=None, receivers=None):
        return inspect(self.path,
                       self.pin if latest is None else latest,
                       self.pinned_receivers if receivers is None else receivers)

    def second(self):
        history_fx = self.fx.fx.fx
        register, nonce, anchor = history_fx.second()
        history_fx.pin = history_fx.save(register, nonce, 1, ZERO, anchor)["latest_digest"]
        self.fx.fx.bundle = self.root / "new-dossier-export"
        self.fx.fx.export()
        nonce = "4" * 64
        source = self.root / "second-receiver-register.sqlite3"
        initialize_source(source)
        signed = self.fx.sign(nonce)
        common = self.fx.common()
        record_source(source, common[0], signed, nonce, *common[1:],
                      self.fx.recipient.public_key())
        return source, common[0], nonce, common[1]

    def test_empty_history(self):
        self.assertEqual(self.read()["sequence"], 0)

    def test_signed_receipt_history_roundtrip(self):
        self.pin = self.save()["latest_digest"]
        self.assertEqual(self.read()["sequence"], 1)
        self.assertEqual(self.read()["authorization"], "DENY")

    def test_two_different_export_histories(self):
        self.pin = self.save()["latest_digest"]
        source, export, nonce, digest_head = self.second()
        self.pin = self.save(source, export, nonce, digest_head)["latest_digest"]
        self.assertEqual(self.read()["sequence"], 2)

    def test_duplicate_nonce_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_stale_external_write_pin_denied(self):
        self.pin = self.save()["latest_digest"]
        source, export, nonce, digest_head = self.second()
        with self.assertRaises(EvidenceRejected):
            self.save(source, export, nonce, digest_head, expected=ZERO)

    def test_stale_external_read_pin_denied(self):
        self.save()
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_history_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_export_lineage")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_first_event_denied(self):
        self.pin = self.save()["latest_digest"]
        source, export, nonce, digest_head = self.second()
        self.pin = self.save(source, export, nonce, digest_head)["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM received_export_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_altered_history_bytes_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE received_export_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_invalid_receiver_signature_with_recomputed_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            doc = json.loads(con.execute(
                "SELECT payload FROM received_export_lineage").fetchone()[0])
            receipt = json.loads(base64.b64decode(doc["receipt_b64"]))
            receipt["signature"] = "AA=="
            doc["receipt_b64"] = base64.b64encode(serialize(receipt)).decode("ascii")
            altered = serialize(doc)
            con.execute("UPDATE received_export_lineage SET payload=?,event_digest=?",
                        (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(altered))

    def test_changed_signed_inventory_with_recomputed_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            doc = json.loads(con.execute(
                "SELECT payload FROM received_export_lineage").fetchone()[0])
            doc["inventory_sha256"] = "f" * 64
            altered = serialize(doc)
            con.execute("UPDATE received_export_lineage SET payload=?,event_digest=?",
                        (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(altered))

    def test_untrusted_recipient_key_denied(self):
        self.pin = self.save()["latest_digest"]
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.read(receivers={public_id(outsider): outsider})

    def test_empty_recipient_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.read(receivers={})

    def test_modified_source_receipt_denied(self):
        with sqlite3.connect(self.fx.register) as con:
            con.execute("UPDATE received_dossier_exports SET receipt=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_missing_original_export_denied(self):
        (self.fx.fx.bundle / "dossier-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_predecessor_link_mutated_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE received_export_lineage SET previous_digest=?",
                        ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_noncanonical_record_even_with_recomputed_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            original = con.execute(
                "SELECT payload FROM received_export_lineage").fetchone()[0]
            modified = original + b" "
            con.execute("UPDATE received_export_lineage SET payload=?,event_digest=?",
                        (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(modified))

    def test_full_database_restore_detected_by_independent_head(self):
        old = self.path.read_bytes()
        self.pin = self.save()["latest_digest"]
        self.path.write_bytes(old)
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_existing_database_not_overwritten(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
