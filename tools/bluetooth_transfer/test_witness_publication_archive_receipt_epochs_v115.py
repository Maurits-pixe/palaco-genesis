"""v11.5 epoch-bound historical signature and anti-rollback regressions."""
import base64
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_custody_journal_v113 import CustodyInspectionJournalTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_custody_v112 import attest
from witness_publication_archive_receipt_checkpoint_v114 import (
    create_transition, roster_digest,
)
from witness_publication_archive_receipt_epochs_v115 import (
    registry_digest, inspect_epochs,
)


class HistoricalCustodyEpochTests(unittest.TestCase):
    def setUp(self):
        fx = CustodyInspectionJournalTests(methodName="test_empty_genesis")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.fx.head = self.fx.append()["latest_digest"]
        self.a, self.b = self.fx.fx.signers
        self.c = Ed25519PrivateKey.generate()
        self.first = self.fx.fx.keys
        self.second = {public_id(k.public_key()): k.public_key()
                       for k in (self.b, self.c)}
        self.old_governor = Ed25519PrivateKey.generate()
        self.new_governor = Ed25519PrivateKey.generate()
        self.transition = create_transition(
            2, roster_digest(self.first), self.first, self.second,
            self.old_governor, self.new_governor)
        self.epochs = [
            {"start_cycle": 1, "revision": 1, "custodians": self.first,
             "transition": None, "transition_digest": ZERO,
             "old_governor": None, "new_governor": None}
        ]
        self.count = 1

    def add_epoch(self):
        self.epochs.append({
            "start_cycle": 2, "revision": 2, "custodians": self.second,
            "transition": self.transition, "transition_digest": digest(self.transition),
            "old_governor": self.old_governor.public_key(),
            "new_governor": self.new_governor.public_key()
        })

    def append_second_fixture(self):
        # A controlled SQLite fixture: v11.3 append cannot yet activate a new
        # roster because it intentionally enforces the same roster for all history.
        # This migration fixture never writes outside the temporary test journal.
        challenge = "b" * 64
        receipts = [attest(self.fx.fx.bundle, challenge, self.fx.fx.pin,
                           self.fx.fx.exporter.public_key(), self.fx.fx.fx.roster, k)
                    for k in (self.b, self.c)]
        from witness_publication_archive_receipt_custody_v112 import inventory
        root, _ = inventory(self.fx.fx.bundle)
        event = {"version": "PALACO-BT-CI-INSPECTION-CYCLE-JOURNAL-V1",
                 "cycle": 2, "previous_digest": self.fx.head,
                 "challenge": challenge, "root_sha256": root,
                 "history_head": self.fx.fx.pin,
                 "receipts_b64": [base64.b64encode(r).decode("ascii") for r in receipts],
                 "decision": "HOLD", "authorization": "DENY"}
        raw = serialize(event)
        head = digest(raw)
        with sqlite3.connect(self.fx.path) as con:
            con.execute("INSERT INTO custody_inspection_cycles VALUES (?,?,?,?,?,?)",
                        (2, challenge, root, self.fx.head, head, raw))
        self.fx.head = head
        self.count = 2
        self.add_epoch()

    def verify(self, epochs=None, pin=None, count=None, head=None):
        used = self.epochs if epochs is None else epochs
        n = self.count if count is None else count
        registry_pin = registry_digest(used, n) if pin is None else pin
        return inspect_epochs(
            self.fx.path, self.fx.fx.bundle,
            self.fx.head if head is None else head, self.fx.fx.pin,
            registry_pin, n, used, self.fx.fx.exporter.public_key(),
            self.fx.fx.fx.roster)

    def test_genesis_epoch_history(self):
        self.assertEqual(self.verify()["cycles"], 1)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_rotated_second_epoch_preserves_original_signatures(self):
        self.append_second_fixture()
        self.assertEqual(self.verify()["epochs"], 2)

    def test_historical_receipts_not_verified_with_current_keys(self):
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=[{**self.epochs[0], "custodians": self.second},
                                self.epochs[1]])

    def test_missing_transition_denied(self):
        self.append_second_fixture()
        self.epochs[1]["transition"] = None
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_transition_pin_denied(self):
        self.append_second_fixture()
        self.epochs[1]["transition_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_untrusted_successor_governor_denied(self):
        self.append_second_fixture()
        self.epochs[1]["new_governor"] = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_epoch_reordering_denied(self):
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=list(reversed(self.epochs)))

    def test_missing_expected_epoch_denied(self):
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=self.epochs[:1])

    def test_stale_epoch_registry_pin_denied(self):
        original_pin = registry_digest(self.epochs, 1)
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(pin=original_pin)

    def test_stale_journal_head_denied(self):
        old_head = self.fx.head
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=old_head)

    def test_missing_inspection_cycle_denied(self):
        self.append_second_fixture()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("DELETE FROM custody_inspection_cycles WHERE cycle=1")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_new_signers_cannot_forge_prior_epoch_receipt(self):
        self.append_second_fixture()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE custody_inspection_cycles SET payload=x'0102' WHERE cycle=1")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_duplicate_epoch_boundary_denied(self):
        self.append_second_fixture()
        self.epochs[1]["start_cycle"] = 1
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_future_epoch_denied(self):
        self.append_second_fixture()
        self.epochs[1]["start_cycle"] = 3
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_unapproved_roster_change_denied(self):
        self.append_second_fixture()
        self.epochs[1]["custodians"] = self.first
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_old_epoch_original_archive_tamper_denied(self):
        self.append_second_fixture()
        segment = self.fx.fx.bundle / "segment-000001.json"
        segment.write_bytes(segment.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_wrong_expected_count_denied(self):
        self.append_second_fixture()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=1)


if __name__ == "__main__":
    unittest.main()
