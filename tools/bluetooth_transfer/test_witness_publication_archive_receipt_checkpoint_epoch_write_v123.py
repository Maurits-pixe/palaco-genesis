"""v12.3 transactional checkpoint epoch append and fail-closed regressions."""
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_witness_epochs_v122 import (
    HistoricalCheckpointWitnessEpochTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_v114 import roster_digest
from witness_publication_archive_receipt_checkpoint_succession_v121 import sign_receipt
from witness_publication_archive_receipt_checkpoint_witness_epochs_v122 import (
    registry_digest, inspect_epochs,
)
from witness_publication_archive_receipt_checkpoint_epoch_write_v123 import append_epoch


class TransactionalWitnessEpochWriterTests(unittest.TestCase):
    def setUp(self):
        fx = HistoricalCheckpointWitnessEpochTests(methodName="test_one_original_witness_epoch")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        fx.append_first()
        self.old_head = fx.fx.head
        self.old_pin = registry_digest(fx.epochs, 1)
        self.next_epochs = fx.epochs[:]
        self.second = fx.fx.second_checkpoint()
        self.keys = (fx.a, fx.b)
        self.receipts = self.make_receipts()
        self.next_pin = registry_digest(self.next_epochs, 2)

    def make_receipts(self):
        return [sign_receipt(2, self.old_head, digest(self.second["checkpoint"]), k)
                for k in self.keys]

    def rotate(self):
        self.keys = (self.fx.b, self.fx.c)
        self.second["witnesses"] = self.fx.roster2
        self.receipts = self.make_receipts()
        self.next_epochs = self.fx.epochs + [{
            "start_sequence": 2, "revision": 2,
            "witnesses": self.fx.roster2,
            "transition": self.fx.transition,
            "transition_digest": digest(self.fx.transition),
            "old_governor": self.fx.governor1.public_key(),
            "new_governor": self.fx.governor2.public_key(),
        }]
        self.next_pin = registry_digest(self.next_epochs, 2)

    def write(self, **changes):
        args = {
            "journal": self.fx.fx.journal,
            "independently_pinned_prior_head": self.old_head,
            "independently_pinned_prior_count": 1,
            "previous_epochs": self.fx.epochs,
            "next_epochs": self.next_epochs,
            "independently_pinned_prior_registry": self.old_pin,
            "independently_approved_next_registry": self.next_pin,
            "independent_prior_sources": self.fx.fx.sources[:],
            "new_source": self.second,
            "new_witness_receipts": self.receipts,
        }
        args.update(changes)
        return append_epoch(**args)

    def count(self):
        with sqlite3.connect(self.fx.fx.journal) as con:
            return con.execute("SELECT COUNT(*) FROM checkpoint_succession").fetchone()[0]

    def test_append_same_epoch(self):
        result = self.write()
        self.assertEqual(result["entries"], 2)
        self.assertEqual(result["authorization"], "DENY")
        self.assertIn("REQUIRES_INDEPENDENT_ANCHOR", result["status"])
        self.assertEqual(inspect_epochs(
            self.fx.fx.journal, result["latest_digest"], result["epoch_registry_digest"],
            2, self.next_epochs, self.fx.fx.sources + [self.second])["entries"], 2)

    def test_rotated_witness_append_preserves_old_signatures(self):
        self.rotate()
        result = self.write()
        self.assertEqual(inspect_epochs(
            self.fx.fx.journal, result["latest_digest"], result["epoch_registry_digest"],
            2, self.next_epochs, self.fx.fx.sources + [self.second])["epochs"], 2)

    def test_rotated_new_receipt_from_retired_key_denied(self):
        self.rotate()
        old_receipts = [sign_receipt(2, self.old_head,
                        digest(self.second["checkpoint"]), k)
                        for k in (self.fx.a, self.fx.b)]
        with self.assertRaises(EvidenceRejected):
            self.write(new_witness_receipts=old_receipts)
        self.assertEqual(self.count(), 1)

    def test_future_epoch_without_approved_transition_denied(self):
        self.rotate()
        forged = [self.next_epochs[0], {**self.next_epochs[1], "transition": None}]
        with self.assertRaises(EvidenceRejected):
            self.write(next_epochs=forged)

    def test_stale_high_water_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_pinned_prior_head=ZERO)
        self.assertEqual(self.count(), 1)

    def test_stale_prior_registry_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_pinned_prior_registry=ZERO)

    def test_unapproved_next_registry_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_approved_next_registry=ZERO)

    def test_wrong_expected_predecessor_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(independently_pinned_prior_count=0)

    def test_duplicate_competing_append_denied(self):
        self.write()
        with self.assertRaises(EvidenceRejected):
            self.write()
        self.assertEqual(self.count(), 2)

    def test_repeated_receipt_signer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(new_witness_receipts=[self.receipts[0], self.receipts[0]])

    def test_checkpoint_history_missing_denied(self):
        with sqlite3.connect(self.fx.fx.journal) as con:
            con.execute("DELETE FROM checkpoint_succession WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.write()

    def test_changed_anchor_origin_denied(self):
        changed = {**self.second, "initial_anchor": (ZERO, ZERO, 0)}
        with self.assertRaises(EvidenceRejected):
            self.write(new_source=changed)

    def test_unauthorized_witness_roster_denied(self):
        self.rotate()
        changed = {**self.second, "witnesses": self.fx.roster1}
        with self.assertRaises(EvidenceRejected):
            self.write(new_source=changed)

    def test_unapproved_governor_denied(self):
        self.rotate()
        changed = [self.next_epochs[0], {**self.next_epochs[1],
                   "new_governor": Ed25519PrivateKey.generate().public_key()}]
        with self.assertRaises(EvidenceRejected):
            self.write(next_epochs=changed)


if __name__ == "__main__":
    unittest.main()
