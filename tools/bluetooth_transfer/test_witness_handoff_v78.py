"""v7.8 dual-signed recovery handoff, receiver binding, replay/fork tests."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_v77 import PublicationTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_publication_v77 import inspect as inspect_publication
from witness_handoff_v78 import (
    initialize, propose, acknowledge, verify, register, inspect_register,
)

HANDOFF = "1" * 64


class ReceiverHandoffTests(unittest.TestCase):
    def setUp(self):
        self.fx = PublicationTests(methodName="test_empty_genesis_anchored")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        previous, outcome = self.fx.record("c")
        self.previous = previous
        self.outcome = outcome
        self.publication_receipts = self.fx.receipts(previous, outcome)
        self.sender = Ed25519PrivateKey.generate()
        self.receiver = Ed25519PrivateKey.generate()
        self.alternate = Ed25519PrivateKey.generate()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "handoff.sqlite3"
        initialize(self.path)
        self.pending = self.pending_state()
        self.proposal = propose(HANDOFF, self.pending,
                                self.sender, self.receiver.public_key())
        self.ack = acknowledge(self.proposal, self.receiver)

    def pending_state(self):
        return inspect_publication(
            self.fx.fx.journal, self.previous, self.fx.fx.custodians,
            self.publication_receipts, self.fx.publishers)

    def store(self, handoff_id=HANDOFF, proposal=None, ack=None):
        return register(
            self.path, self.fx.fx.journal, self.previous,
            self.fx.fx.custodians, self.publication_receipts,
            self.fx.publishers, self.proposal if proposal is None else proposal,
            self.ack if ack is None else ack, handoff_id,
            self.sender.public_key(), self.receiver.public_key())

    def test_valid_signed_receiver_handoff(self):
        result = self.store()
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(inspect_register(self.path, HANDOFF,
                         self.outcome["latest_digest"],
                         self.sender.public_key(),
                         self.receiver.public_key())["decision"], "HOLD")

    def test_duplicate_handoff_id_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_reused_target_with_different_handoff_id_denied(self):
        self.store()
        other_id = "2" * 64
        changed = propose(other_id, self.pending,
                          self.sender, self.receiver.public_key())
        with self.assertRaises(EvidenceRejected):
            self.store(other_id, changed, acknowledge(changed, self.receiver))

    def test_wrong_receiver_signature_denied(self):
        other = propose(HANDOFF, self.pending,
                        self.sender, self.alternate.public_key())
        wrong_ack = acknowledge(other, self.alternate)
        with self.assertRaises(EvidenceRejected):
            self.store(ack=wrong_ack)

    def test_wrong_sender_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            verify(self.proposal, self.ack, HANDOFF, self.pending,
                   self.alternate.public_key(), self.receiver.public_key())

    def test_receiver_bound_to_specific_identity(self):
        other = propose(HANDOFF, self.pending,
                        self.sender, self.alternate.public_key())
        with self.assertRaises(EvidenceRejected):
            self.store(proposal=other, ack=acknowledge(other, self.alternate))

    def test_reused_ack_for_modified_proposal_denied(self):
        modified = propose("3" * 64, self.pending,
                           self.sender, self.receiver.public_key())
        with self.assertRaises(EvidenceRejected):
            self.store(proposal=modified)

    def test_tampered_ack_denied(self):
        doc = json.loads(self.ack)
        doc["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.store(ack=serialize(doc))

    def test_noncanonical_ack_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(ack=self.ack + b" ")

    def test_conflicting_third_publisher_denied(self):
        from witness_publication_v77 import sign
        self.publication_receipts.append(sign(
            self.outcome["ordinal"], self.outcome["generation"],
            self.previous, "f" * 64, self.fx.private[2]))
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_already_published_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            register(self.path, self.fx.fx.journal,
                     self.outcome["latest_digest"], self.fx.fx.custodians,
                     [], self.fx.publishers, self.proposal, self.ack,
                     HANDOFF, self.sender.public_key(),
                     self.receiver.public_key())

    def test_register_mutation_denied(self):
        import sqlite3
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE handoffs SET acknowledgment=x'0102'")
        with self.assertRaises(EvidenceRejected):
            inspect_register(self.path, HANDOFF, self.outcome["latest_digest"],
                             self.sender.public_key(), self.receiver.public_key())

    def test_no_register_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_invalid_handoff_id_denied(self):
        with self.assertRaises(EvidenceRejected):
            propose("invalid", self.pending, self.sender,
                    self.receiver.public_key())

    def test_same_signer_receiver_denied(self):
        with self.assertRaises(EvidenceRejected):
            propose(HANDOFF, self.pending, self.sender,
                    self.sender.public_key())


if __name__ == "__main__":
    unittest.main()
