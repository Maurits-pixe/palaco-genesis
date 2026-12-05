"""v11.6 guarded epoch-aware write: positive and fail-closed regressions."""
import sqlite3
import unittest

from test_witness_publication_archive_receipt_epochs_v115 import HistoricalCustodyEpochTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from witness_publication_archive_receipt_custody_v112 import attest
from witness_publication_archive_receipt_epochs_v115 import (
    registry_digest, inspect_epochs,
)
from witness_publication_archive_receipt_epoch_write_v116 import append_epoch

CHALLENGE2 = "b" * 64


class GuardedEpochWriteTests(unittest.TestCase):
    def setUp(self):
        fx = HistoricalCustodyEpochTests(methodName="test_genesis_epoch_history")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.journal = fx.fx.path
        self.archive = fx.fx.fx.bundle
        self.archive_head = fx.fx.fx.pin
        self.old_head = fx.fx.head
        self.prior_epochs = fx.epochs[:]
        self.next_epochs = fx.epochs[:]
        self.prior_pin = registry_digest(self.prior_epochs, 1)
        self.keys = (fx.a, fx.b)
        self.receipts = self.make_receipts()
        self.next_pin = registry_digest(self.next_epochs, 2)

    def make_receipts(self, challenge=CHALLENGE2):
        return [attest(self.archive, challenge, self.archive_head,
                       self.fx.fx.fx.exporter.public_key(),
                       self.fx.fx.fx.fx.roster, key) for key in self.keys]

    def write(self, **changes):
        args = {
            "journal": self.journal, "archive": self.archive,
            "challenge": CHALLENGE2, "cycle": 2,
            "independently_pinned_prior_head": self.old_head,
            "independently_pinned_archive_head": self.archive_head,
            "prior_epochs": self.prior_epochs, "proposed_epochs": self.next_epochs,
            "independently_pinned_prior_registry": self.prior_pin,
            "independently_approved_next_registry": self.next_pin,
            "receipts": self.receipts,
            "exporter": self.fx.fx.fx.exporter.public_key(),
            "recipients": self.fx.fx.fx.fx.roster,
        }
        args.update(changes)
        return append_epoch(**args)

    def enable_rotation(self):
        self.fx.add_epoch()
        self.next_epochs = self.fx.epochs[:]
        self.keys = (self.fx.b, self.fx.c)
        self.receipts = self.make_receipts()
        self.next_pin = registry_digest(self.next_epochs, 2)

    def check_next(self, result):
        return inspect_epochs(
            self.journal, self.archive, result["latest_digest"],
            self.archive_head, result["epoch_registry_digest"],
            2, self.next_epochs,
            self.fx.fx.fx.exporter.public_key(), self.fx.fx.fx.fx.roster)

    def test_same_epoch_append(self):
        result = self.write()
        self.assertEqual(self.check_next(result)["cycles"], 2)
        self.assertEqual(result["authorization"], "DENY")
        self.assertIn("REQUIRES_INDEPENDENT_ANCHOR", result["status"])

    def test_rotated_epoch_appends_only_new_signers(self):
        self.enable_rotation()
        result = self.write()
        self.assertEqual(self.check_next(result)["epochs"], 2)

    def test_rotated_epoch_rejects_retired_signer(self):
        self.enable_rotation()
        old_receipts = self.make_receipts()
        self.keys = (self.fx.a, self.fx.b)
        old_receipts = self.make_receipts()
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=old_receipts)

    def test_stale_journal_pin_denied_without_write(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_pinned_prior_head=ZERO)
        self.assertEqual(self.row_count(), 1)

    def test_stale_registry_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_approved_next_registry=ZERO)
        self.assertEqual(self.row_count(), 1)

    def test_stale_prior_registry_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_pinned_prior_registry=ZERO)
        self.assertEqual(self.row_count(), 1)

    def test_missing_signed_transition_denied(self):
        self.enable_rotation()
        altered = [self.next_epochs[0], {**self.next_epochs[1], "transition": None}]
        with self.assertRaises(EvidenceRejected):
            self.write(proposed_epochs=altered)
        self.assertEqual(self.row_count(), 1)

    def test_wrong_rotated_boundary_denied(self):
        self.enable_rotation()
        altered = [self.next_epochs[0], {**self.next_epochs[1], "start_cycle": 1}]
        with self.assertRaises(EvidenceRejected):
            self.write(proposed_epochs=altered)

    def test_unapproved_roster_rewrite_denied(self):
        changed = dict(self.prior_epochs[0])
        changed["custodians"] = self.fx.second
        with self.assertRaises(EvidenceRejected):
            self.write(proposed_epochs=[changed])
        self.assertEqual(self.row_count(), 1)

    def test_wrong_cycle_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(cycle=3)

    def test_duplicate_write_denied(self):
        self.write()
        with self.assertRaises(EvidenceRejected):
            self.write()
        self.assertEqual(self.row_count(), 2)

    def test_duplicate_challenge_denied(self):
        receipts = self.make_receipts(challenge="a" * 64)
        with self.assertRaises(EvidenceRejected):
            self.write(challenge="a" * 64, receipts=receipts)

    def test_only_one_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts[:1])

    def test_changed_original_archive_denied(self):
        p = self.archive / "segment-000001.json"
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.write()
        self.assertEqual(self.row_count(), 1)

    def test_unapproved_governor_denied(self):
        self.enable_rotation()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        altered = [self.next_epochs[0], {**self.next_epochs[1],
                    "new_governor": Ed25519PrivateKey.generate().public_key()}]
        with self.assertRaises(EvidenceRejected):
            self.write(proposed_epochs=altered)

    def row_count(self):
        with sqlite3.connect(self.journal) as con:
            return con.execute("SELECT COUNT(*) FROM custody_inspection_cycles").fetchone()[0]


if __name__ == "__main__":
    unittest.main()
