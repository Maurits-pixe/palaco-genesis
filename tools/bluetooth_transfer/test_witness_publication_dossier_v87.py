"""PALACO v8.7 signed publication handoff and conflict regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_external_anchor_v86 import ExternalAnchorTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_external_anchor_v86 import sign as sign_anchor
from witness_publication_dossier_v87 import (
    propose, acknowledge, verify, initialize, record, inspect_record,
)

NONCE = "6" * 64


class PublicationDossierTests(unittest.TestCase):
    def setUp(self):
        self.fx = ExternalAnchorTests(methodName="test_genesis_anchor")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.advance()
        self.anchored = self.fx.anchored_votes
        self.pending = self.fx.first_pending_votes()
        self.sender = Ed25519PrivateKey.generate()
        self.receiver = Ed25519PrivateKey.generate()
        self.outsider = Ed25519PrivateKey.generate()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.register = Path(temp.name) / "publication-dossiers.sqlite3"
        initialize(self.register)
        self.packet = self.make_packet()
        self.ack = acknowledge(self.packet, self.receiver)

    def inputs(self):
        return (self.fx.fx.path, NONCE, 0, self.fx.anchored_previous,
                self.fx.anchored_head, self.fx.fx.fx.pinned, self.fx.roster)

    def make_packet(self, nonce=NONCE, anchored=None, pending=None,
                    receiver=None):
        journal, _, sequence, previous, latest, custodians, roster = self.inputs()
        return propose(
            journal, nonce, sequence, previous, latest,
            self.anchored if anchored is None else anchored,
            self.pending if pending is None else pending,
            custodians, roster, self.sender,
            self.receiver.public_key() if receiver is None else receiver)

    def check(self, packet=None, ack=None, nonce=NONCE, sender=None, receiver=None):
        journal, _, sequence, previous, latest, custodians, roster = self.inputs()
        return verify(journal, self.packet if packet is None else packet,
                      self.ack if ack is None else ack,
                      nonce, sequence, previous, latest, custodians, roster,
                      self.sender.public_key() if sender is None else sender,
                      self.receiver.public_key() if receiver is None else receiver)

    def store(self, packet=None, ack=None, nonce=NONCE):
        journal, _, sequence, previous, latest, custodians, roster = self.inputs()
        return record(
            self.register, journal, self.packet if packet is None else packet,
            self.ack if ack is None else ack, nonce, sequence, previous, latest,
            custodians, roster, self.sender.public_key(),
            self.receiver.public_key())

    def readback(self):
        journal, _, sequence, previous, latest, custodians, roster = self.inputs()
        return inspect_record(self.register, journal, NONCE, sequence,
                              previous, latest, custodians, roster,
                              self.sender.public_key(), self.receiver.public_key())

    def test_dual_signed_dossier(self):
        self.assertEqual(self.check()["status"], "PENDING_PUBLICATION_HANDOFF")
        self.assertEqual(self.check()["authorization"], "DENY")

    def test_register_and_independent_readback(self):
        self.store()
        self.assertEqual(self.readback()["decision"], "HOLD")

    def test_duplicate_nonce_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_new_nonce_same_pending_head_denied(self):
        self.store()
        other_nonce = "7" * 64
        other_packet = self.make_packet(nonce=other_nonce)
        with self.assertRaises(EvidenceRejected):
            self.store(other_packet, acknowledge(other_packet, self.receiver),
                       other_nonce)

    def test_wrong_sender_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.check(sender=self.outsider.public_key())

    def test_wrong_receiver_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.check(receiver=self.outsider.public_key())

    def test_unaddressed_receiver_cannot_acknowledge(self):
        with self.assertRaises(EvidenceRejected):
            acknowledge(self.packet, self.outsider)

    def test_sender_receiver_cannot_be_identical(self):
        with self.assertRaises(EvidenceRejected):
            self.make_packet(receiver=self.sender.public_key())

    def test_replayed_ack_with_other_packet_denied(self):
        other_packet = self.make_packet(nonce="7" * 64)
        with self.assertRaises(EvidenceRejected):
            self.check(packet=other_packet)

    def test_conflicting_third_pending_witness_denied(self):
        conflict = self.pending + [sign_anchor(
            "PENDING_EXTERNAL_PUBLICATION", 1, self.fx.anchored_head,
            "f" * 64, self.fx.signers[2])]
        with self.assertRaises(EvidenceRejected):
            self.make_packet(pending=conflict)

    def test_conflicting_third_anchored_witness_denied(self):
        conflict = self.anchored + [sign_anchor(
            "ANCHORED", 0, "0" * 64, "0" * 64,
            self.fx.signers[2])]
        # A third agreeing vote is valid, whereas changing just one
        # signature or policy cannot be concealed behind 2 valid votes.
        self.assertIsInstance(self.make_packet(anchored=conflict), bytes)
        changed = json.loads(conflict[2])
        changed["authorization"] = "ALLOW"
        with self.assertRaises(EvidenceRejected):
            self.make_packet(anchored=conflict[:2] + [serialize(changed)])

    def test_missing_quorum_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.make_packet(pending=self.pending[:1])

    def test_duplicate_witness_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.make_packet(pending=[self.pending[0], self.pending[0]])

    def test_tampered_ack_signature_denied(self):
        modified = json.loads(self.ack)
        modified["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.check(ack=serialize(modified))

    def test_noncanonical_packet_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.check(packet=self.packet + b" ")

    def test_nested_attestation_mutation_denied(self):
        document = json.loads(self.packet)
        document["pending_attestations"][0] = document["anchored_attestations"][0]
        with self.assertRaises(EvidenceRejected):
            self.check(packet=serialize(document))

    def test_changed_source_history_denied(self):
        with sqlite3.connect(self.fx.fx.path) as db:
            db.execute("UPDATE archive_custody_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_anchored_journal_not_a_pending_handoff(self):
        self.fx.anchored_sequence = 1
        self.fx.anchored_previous = "0" * 64
        self.fx.anchored_head = self.fx.fx.pin
        self.fx.anchored_votes = self.fx.votes(
            "ANCHORED", 1, "0" * 64, self.fx.fx.pin)
        with self.assertRaises(EvidenceRejected):
            self.fx.inspect(self.pending)

    def test_stored_packet_mutation_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE publication_dossiers SET packet=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_stored_ack_mutation_denied(self):
        self.store()
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE publication_dossiers SET acknowledgment=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.readback()

    def test_no_register_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)


if __name__ == "__main__":
    unittest.main()
