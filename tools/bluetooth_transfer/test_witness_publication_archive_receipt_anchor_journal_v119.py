"""v11.9 independent recovery attempt journal positive/negative regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from test_witness_publication_archive_receipt_anchor_cas_v118 import SignedAnchorCasReadbackTests
from verify_scm_ci_incident import EvidenceRejected
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_anchor_journal_v119 import (
    initialize, append, inspect,
)


class SignedRecoveryAttemptJournalTests(unittest.TestCase):
    def setUp(self):
        fx = SignedAnchorCasReadbackTests(methodName="test_signed_observation_is_deny_only")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "readback-v119.sqlite"
        initialize(self.path)
        self.start = (fx.doc["prior_head"], fx.doc["prior_registry"],
                      fx.doc["prior_cycles"])
        self.proof = dict(
            review=fx.review, intent=fx.intent, observation=fx.observation,
            review_digest=fx.review_pin, intent_digest=fx.intent_pin,
            observation_digest=digest(fx.observation),
            reviewers=fx.keys, observer=fx.observer.public_key(),
            read_head=fx.doc["candidate_head"],
            read_registry=fx.doc["next_registry"],
            read_cycles=fx.doc["next_cycles"])
        self.head = ZERO

    def write(self, proof=None, previous=None, attempts=None, start=None):
        return append(self.path, self.head if previous is None else previous,
                      [] if attempts is None else attempts,
                      self.proof if proof is None else proof,
                      self.start if start is None else start)

    def verify(self, head=None, attempts=None, start=None):
        return inspect(self.path, self.head if head is None else head,
                       [self.proof] if attempts is None else attempts,
                       self.start if start is None else start)

    def test_create_once_and_independent_replay(self):
        self.head = self.write()["latest_digest"]
        result = self.verify()
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(result["last_external_tuple"][0], self.fx.doc["candidate_head"])

    def test_empty_genesis(self):
        self.assertEqual(self.verify(attempts=[])["attempts"], 0)

    def test_duplicate_attempt_denied(self):
        self.head = self.write()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.write(attempts=[self.proof])
        self.assertEqual(self.row_count(), 1)

    def test_wrong_history_pin_denied(self):
        self.head = self.write()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_missing_independent_evidence_denied(self):
        self.head = self.write()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.verify(attempts=[])

    def test_changed_observation_pin_denied(self):
        changed = {**self.proof, "observation_digest": ZERO}
        with self.assertRaises(EvidenceRejected):
            self.write(proof=changed)
        self.assertEqual(self.row_count(), 0)

    def test_changed_signed_readback_denied(self):
        changed = {**self.proof, "read_head": ZERO}
        with self.assertRaises(EvidenceRejected):
            self.write(proof=changed)

    def test_wrong_trusted_start_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(start=(ZERO, self.start[1], self.start[2]))

    def test_wrong_expected_start_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(start=(self.start[0], self.start[1], 500))

    def test_historical_event_mutation_denied(self):
        self.head = self.write()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE anchor_readback_attempts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_history_denied(self):
        self.head = self.write()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM anchor_readback_attempts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_forged_evidence_keys_denied(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from witness_continuity_v63 import public_id
        stranger = Ed25519PrivateKey.generate().public_key()
        changed_keys = dict(self.fx.keys)
        changed_keys.pop(next(iter(changed_keys)))
        changed_keys[public_id(stranger)] = stranger
        with self.assertRaises(EvidenceRejected):
            self.write(proof={**self.proof, "reviewers": changed_keys})

    def test_unauthorized_second_nonce_refused(self):
        self.head = self.write()["latest_digest"]
        changed = dict(self.proof)
        with self.assertRaises(EvidenceRejected):
            self.write(previous=ZERO, attempts=[self.proof], proof=changed)

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def row_count(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM anchor_readback_attempts").fetchone()[0]


if __name__ == "__main__":
    unittest.main()
