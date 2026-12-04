"""v12.5 transition journal: signed witnesses, rollback and split-view guards."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_epoch_transition_v124 import (
    DualGovernorEpochTransitionTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_transition_journal_v125 import (
    initialize, append, inspect, sign_receipt, inspect_split_view,
)


class WitnessedTransitionJournalTests(unittest.TestCase):
    def setUp(self):
        fx = DualGovernorEpochTransitionTests(
            methodName="test_valid_dual_signed_transition_hold")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "transition-v125.sqlite"
        initialize(self.path)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.source = {
            "checkpoint": fx.raw, **fx.arguments(),
            "nonce": "e" * 64,
            "old_governor": fx.old_governor.public_key(),
            "new_governor": fx.new_governor.public_key(),
            "witnesses": roster,
        }
        self.sources = []
        self.head = ZERO

    def receipts(self, sequence=1, predecessor=ZERO, checkpoint=None):
        value = self.source["checkpoint"] if checkpoint is None else checkpoint
        return [sign_receipt(sequence, predecessor, digest(value), k)
                for k in self.keys]

    def write(self, source=None, receipts=None, prior=None, sources=None):
        return append(self.path, self.head if prior is None else prior,
                      self.sources if sources is None else sources,
                      self.source if source is None else source,
                      self.receipts() if receipts is None else receipts)

    def verify(self, head=None, count=None, sources=None):
        return inspect(self.path, self.head if head is None else head,
                       len(self.sources) if count is None else count,
                       self.sources if sources is None else sources)

    def append_one(self):
        result = self.write()
        self.head = result["latest_digest"]
        self.sources.append(self.source)
        return result

    def count(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM transition_checkpoints").fetchone()[0]

    def test_empty_reference_register(self):
        self.assertEqual(self.verify()["entries"], 0)

    def test_first_witnessed_transition(self):
        self.append_one()
        self.assertEqual(self.verify()["entries"], 1)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_reuse_same_checkpoint_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(2, self.head))
        self.assertEqual(self.count(), 1)

    def test_duplicate_witness_denied(self):
        one = self.receipts()[0]
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=[one, one])

    def test_missing_second_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts()[:1])

    def test_untrusted_witness_denied(self):
        outsider = Ed25519PrivateKey.generate()
        bogus = sign_receipt(1, ZERO, digest(self.source["checkpoint"]), outsider)
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=[self.receipts()[0], bogus])

    def test_wrong_receipt_predecessor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(predecessor="f" * 64))

    def test_wrong_receipt_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(checkpoint=b"not-original"))

    def test_stale_local_history_pin_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_missing_external_source_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=[])

    def test_truncated_registry_denied(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM transition_checkpoints")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_historical_row_denied(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE transition_checkpoints SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_stale_write_pin_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(prior=ZERO, sources=self.sources)

    def test_replaced_original_governor_denied(self):
        changed = dict(self.source)
        changed["old_governor"] = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_tampered_new_snapshot_denied(self):
        with sqlite3.connect(self.fx.next_journal) as con:
            con.execute("UPDATE checkpoint_succession SET payload=x'0102' WHERE sequence=2")
        with self.assertRaises(EvidenceRejected):
            self.write()

    def test_identical_signed_claim_detection(self):
        result = inspect_split_view(
            self.source["checkpoint"], self.source["checkpoint"],
            self.source, self.source)
        self.assertEqual(result["classification"], "IDENTICAL_SIGNED_CLAIM")
        self.assertEqual(result["authorization"], "DENY")

    def test_two_valid_signed_competing_claims_detected(self):
        # Both signed candidates bind the same predecessor but differ in
        # their independent challenge. The conflict must not be approved.
        from witness_publication_archive_receipt_epoch_transition_v124 import (
            create_checkpoint,
        )
        alternate = create_checkpoint(
            **self.fx.arguments(), nonce="a" * 64,
            old_governor=self.fx.old_governor,
            new_governor=self.fx.new_governor,
        )
        other = {**self.source, "checkpoint": alternate, "nonce": "a" * 64}
        result = inspect_split_view(
            self.source["checkpoint"], alternate, self.source, other)
        self.assertEqual(result["classification"], "CONFLICTING_SIGNED_SUCCESSORS")
        self.assertEqual(result["authorization"], "DENY")

    def test_unverified_competing_claim_rejected(self):
        fake = dict(self.source)
        fake["checkpoint"] = self.source["checkpoint"] + b" "
        with self.assertRaises(EvidenceRejected):
            inspect_split_view(
                self.source["checkpoint"], fake["checkpoint"],
                self.source, fake)

    def test_wrong_split_view_predecessor_rejected(self):
        fake = dict(self.source)
        fake["prior_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            inspect_split_view(
                self.source["checkpoint"], self.source["checkpoint"],
                self.source, fake)

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
