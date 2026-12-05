"""v8.6 external anchor succession signatures, forks and interrupted publication."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_archive_custody_lineage_v85 import CustodyLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO
from witness_external_anchor_v86 import sign, inspect, verify_quorum


class ExternalAnchorTests(unittest.TestCase):
    def setUp(self):
        self.fx = CustodyLineageTests(methodName="test_empty_history")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.signers = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.roster = {public_id(k.public_key()): k.public_key()
                       for k in self.signers}
        self.anchored_sequence = 0
        self.anchored_previous = ZERO
        self.anchored_head = ZERO
        self.anchored_votes = self.votes("ANCHORED", 0, ZERO, ZERO)

    def votes(self, stage, sequence, previous, latest, signers=(0, 1)):
        return [sign(stage, sequence, previous, latest, self.signers[i])
                for i in signers]

    def inspect(self, pending=None, anchor=None, sequence=None, previous=None,
                anchored_votes=None, roster=None):
        return inspect(self.fx.path,
                       self.anchored_sequence if sequence is None else sequence,
                       self.anchored_head if anchor is None else anchor,
                       self.anchored_previous if previous is None else previous,
                       self.anchored_votes if anchored_votes is None else anchored_votes,
                       [] if pending is None else pending,
                       self.fx.fx.pinned,
                       self.roster if roster is None else roster)

    def advance(self):
        self.fx.pin = self.fx.save()["latest_digest"]
        return self.fx.pin

    def first_pending_votes(self, third=False):
        return self.votes("PENDING_EXTERNAL_PUBLICATION", 1, ZERO,
                          self.fx.pin, (0, 1, 2) if third else (0, 1))

    def anchor_first(self):
        first = self.advance()
        self.anchored_sequence = 1
        self.anchored_previous = ZERO
        self.anchored_head = first
        self.anchored_votes = self.votes("ANCHORED", 1, ZERO, first)
        return first

    def test_genesis_anchor(self):
        self.assertEqual(self.inspect()["status"], "ANCHORED")

    def test_one_pending_successor(self):
        self.advance()
        result = self.inspect(self.first_pending_votes())
        self.assertEqual(result["status"], "PENDING_EXTERNAL_PUBLICATION")
        self.assertEqual(result["authorization"], "DENY")

    def test_pending_three_agreeing_signers(self):
        self.advance()
        self.assertEqual(self.inspect(self.first_pending_votes(True))["decision"],
                         "HOLD")

    def test_first_committed_anchor(self):
        self.anchor_first()
        self.assertEqual(self.inspect()["status"], "ANCHORED")

    def test_second_pending_successor(self):
        first = self.anchor_first()
        other, nonce = self.fx.additional()
        latest = self.fx.save(other, nonce)["latest_digest"]
        result = self.inspect(self.votes(
            "PENDING_EXTERNAL_PUBLICATION", 2, first, latest))
        self.assertEqual(result["sequence"], 2)

    def test_pending_missing_quorum_denied(self):
        self.advance()
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.first_pending_votes()[:1])

    def test_duplicate_signer_denied(self):
        self.advance()
        duplicate = self.first_pending_votes()[:1] * 2
        with self.assertRaises(EvidenceRejected):
            self.inspect(duplicate)

    def test_conflicting_third_signer_denied(self):
        self.advance()
        invalid = self.first_pending_votes() + self.votes(
            "PENDING_EXTERNAL_PUBLICATION", 1, ZERO, "f" * 64, (2,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(invalid)

    def test_untrusted_signer_denied(self):
        self.advance()
        stranger = Ed25519PrivateKey.generate()
        invalid = self.first_pending_votes()[:1] + [sign(
            "PENDING_EXTERNAL_PUBLICATION", 1, ZERO, self.fx.pin, stranger)]
        with self.assertRaises(EvidenceRejected):
            self.inspect(invalid)

    def test_wrong_external_head_denied(self):
        self.advance()
        bogus = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.first_pending_votes(), anchor=bogus,
                         anchored_votes=self.votes("ANCHORED", 0, ZERO, ZERO))

    def test_two_unanchored_generations_denied(self):
        self.advance()
        other, nonce = self.fx.additional()
        second = self.fx.save(other, nonce)["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.votes(
                "PENDING_EXTERNAL_PUBLICATION", 2, ZERO, second))

    def test_pending_votes_on_anchored_journal_denied(self):
        self.anchor_first()
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.votes(
                "PENDING_EXTERNAL_PUBLICATION", 1, ZERO, self.fx.pin))

    def test_invalid_anchor_vote_denied(self):
        corrupted = json.loads(self.anchored_votes[0])
        corrupted["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.inspect(anchored_votes=[
                serialize(corrupted), self.anchored_votes[1]])

    def test_unknown_anchor_roster_denied(self):
        bad = dict(self.roster)
        bad.pop(next(iter(bad)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(roster=bad)

    def test_modified_local_history_denied(self):
        self.advance()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE archive_custody_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.first_pending_votes())

    def test_missing_history_denied(self):
        self.advance()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("DELETE FROM archive_custody_lineage")
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.first_pending_votes())

    def test_noncanonical_vote_denied(self):
        self.advance()
        votes = self.first_pending_votes()
        with self.assertRaises(EvidenceRejected):
            self.inspect([votes[0] + b" ", votes[1]])

    def test_anchor_conflict_third_vote_denied(self):
        self.anchor_first()
        divergent = self.anchored_votes + self.votes(
            "ANCHORED", 1, ZERO, "f" * 64, (2,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(anchored_votes=divergent)

    def test_signature_cannot_promote_authorization(self):
        self.advance()
        doc = json.loads(self.first_pending_votes()[0])
        doc["authorization"] = "ALLOW"
        with self.assertRaises(EvidenceRejected):
            self.inspect([serialize(doc), self.first_pending_votes()[1]])


if __name__ == "__main__":
    unittest.main()
