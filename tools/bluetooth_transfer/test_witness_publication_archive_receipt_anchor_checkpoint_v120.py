"""v12.0 independently signed full recovery-history checkpoint regressions."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_anchor_journal_v119 import SignedRecoveryAttemptJournalTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_anchor_checkpoint_v120 import (
    create_checkpoint, verify_checkpoint,
)


class RecoveryHistoryCheckpointTests(unittest.TestCase):
    def setUp(self):
        fx = SignedRecoveryAttemptJournalTests(
            methodName="test_create_once_and_independent_replay")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.witness = Ed25519PrivateKey.generate()
        self.proofs = []
        self.raw = self.make()

    def make(self, prior=ZERO):
        return create_checkpoint(self.fx.path, self.fx.head, self.proofs,
                                 self.fx.start, prior, self.witness)

    def verify(self, raw=None, prior=ZERO, current=None, witness=None,
               proofs=None, journal_head=None, initial=None):
        data = self.raw if raw is None else raw
        return verify_checkpoint(
            data, self.fx.path,
            self.fx.head if journal_head is None else journal_head,
            self.proofs if proofs is None else proofs,
            self.fx.start if initial is None else initial, prior,
            digest(data) if current is None else current,
            self.witness.public_key() if witness is None else witness)

    def add_one(self):
        self.fx.head = self.fx.write()["latest_digest"]
        self.proofs = [self.fx.proof]
        self.raw = self.make()

    def test_empty_checkpoint(self):
        result = self.verify()
        self.assertEqual(result["attempts"], 0)
        self.assertEqual(result["authorization"], "DENY")

    def test_one_original_signed_recovery_attempt(self):
        self.add_one()
        self.assertEqual(self.verify()["attempts"], 1)

    def test_external_checkpoint_predecessor_binding(self):
        self.add_one()
        self.raw = self.make(prior="a" * 64)
        self.assertEqual(self.verify(prior="a" * 64)["attempts"], 1)
        with self.assertRaises(EvidenceRejected):
            self.verify(prior=ZERO)

    def test_wrong_trusted_witness(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(witness=Ed25519PrivateKey.generate().public_key())

    def test_wrong_independent_checkpoint_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(current=ZERO)

    def test_missing_original_signed_evidence(self):
        self.add_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(proofs=[])

    def test_wrong_independent_journal_head(self):
        self.add_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(journal_head=ZERO)

    def test_wrong_independent_initial_anchor(self):
        self.add_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(initial=(ZERO, self.fx.start[1], self.fx.start[2]))

    def test_altered_original_observation(self):
        self.add_one()
        changed = dict(self.fx.proof)
        changed["observation_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(proofs=[changed])

    def test_historical_event_mutation(self):
        self.add_one()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE anchor_readback_attempts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_historical_event(self):
        self.add_one()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("DELETE FROM anchor_readback_attempts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_stale_checkpoint_after_new_event(self):
        stale = self.raw
        self.add_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=stale)

    def test_invalid_signature_even_with_matching_digest(self):
        self.add_one()
        changed = json.loads(self.raw)
        changed["signature"] = "AA=="
        altered = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=altered, current=digest(altered))

    def test_changed_signed_cycle_with_matching_digest(self):
        self.add_one()
        changed = json.loads(self.raw)
        changed["end_cycles"] += 1
        altered = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=altered, current=digest(altered))

    def test_noncanonical_checkpoint(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")

    def test_wrong_pinned_previous_checkpoint(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior="f" * 64)


if __name__ == "__main__":
    unittest.main()
