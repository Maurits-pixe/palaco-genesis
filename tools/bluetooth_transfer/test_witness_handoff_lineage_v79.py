"""v7.9 tests: complete signed handoff lineage, rollback and fork denial."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_handoff_v78 import HANDOFF, ReceiverHandoffTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_v78 import propose, acknowledge
from witness_handoff_lineage_v79 import (
    ZERO, initialize, append, inspect, digest,
)


class HandoffLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = ReceiverHandoffTests(methodName="test_valid_signed_receiver_handoff")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "handoff-lineage.sqlite3"
        initialize(self.path)
        self.pin = ZERO
        self.senders = {public_id(self.fx.sender.public_key()):
                        self.fx.sender.public_key()}
        self.receivers = {public_id(self.fx.receiver.public_key()):
                          self.fx.receiver.public_key()}

    def record(self, fx=None, handoff_id=HANDOFF, pin=None):
        fx = fx or self.fx
        return append(self.path, fx.path, handoff_id,
                      fx.outcome["latest_digest"], self.pin if pin is None else pin,
                      self.senders, self.receivers)

    def inspect(self, pin=None, senders=None, receivers=None):
        return inspect(self.path, self.pin if pin is None else pin,
                       self.senders if senders is None else senders,
                       self.receivers if receivers is None else receivers)

    def additional(self):
        other = ReceiverHandoffTests(methodName="test_valid_signed_receiver_handoff")
        other.setUp()
        self.addCleanup(other.doCleanups)
        new_id = "2" * 64
        other.proposal = propose(new_id, other.pending, other.sender,
                                 other.receiver.public_key())
        other.ack = acknowledge(other.proposal, other.receiver)
        other.store(handoff_id=new_id)
        self.senders[public_id(other.sender.public_key())] = other.sender.public_key()
        self.receivers[public_id(other.receiver.public_key())] = other.receiver.public_key()
        return other, new_id

    def test_empty_lineage_anchored_to_zero(self):
        self.assertEqual(self.inspect()["sequence"], 0)

    def test_one_verified_handoff(self):
        result = self.record()
        self.pin = result["latest_digest"]
        self.assertEqual(self.inspect()["sequence"], 1)
        self.assertEqual(self.inspect()["authorization"], "DENY")

    def test_two_distinct_signed_handoffs(self):
        self.pin = self.record()["latest_digest"]
        other, new_id = self.additional()
        self.pin = self.record(other, new_id)["latest_digest"]
        self.assertEqual(self.inspect()["sequence"], 2)

    def test_old_external_anchor_rejected(self):
        self.record()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_repeat_handoff_rejected(self):
        self.pin = self.record()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.record()

    def test_stale_append_anchor_rejected(self):
        self.pin = self.record()["latest_digest"]
        other, new_id = self.additional()
        with self.assertRaises(EvidenceRejected):
            self.record(other, new_id, pin=ZERO)

    def test_removed_event_rejected(self):
        self.pin = self.record()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM lineage")
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_corrupted_payload_rejected(self):
        self.pin = self.record()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_corrupt_acknowledgement_rejected_even_if_hash_recomputed(self):
        self.pin = self.record()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            raw = db.execute("SELECT payload FROM lineage WHERE sequence=1").fetchone()[0]
            doc = json.loads(raw)
            doc["acknowledgment"] = "AA=="
            changed = serialize(doc)
            db.execute("UPDATE lineage SET payload=?,event_digest=?",
                       (changed, digest(changed)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(pin=digest(changed))

    def test_untrusted_sender_rejected(self):
        self.pin = self.record()["latest_digest"]
        wrong = {public_id(Ed25519PrivateKey.generate().public_key()):
                 Ed25519PrivateKey.generate().public_key()}
        with self.assertRaises(EvidenceRejected):
            self.inspect(senders=wrong)

    def test_untrusted_receiver_rejected(self):
        self.pin = self.record()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.inspect(receivers={})

    def test_missing_middle_handoff_denied(self):
        self.pin = self.record()["latest_digest"]
        other, new_id = self.additional()
        self.pin = self.record(other, new_id)["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_broken_predecessor_hash_denied(self):
        self.pin = self.record()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE lineage SET previous_digest=?", ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_noncanonical_event_denied(self):
        self.pin = self.record()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            raw = db.execute("SELECT payload FROM lineage WHERE sequence=1").fetchone()[0]
            changed = raw + b" "
            db.execute("UPDATE lineage SET payload=?,event_digest=?",
                       (changed, digest(changed)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(pin=digest(changed))

    def test_source_mutation_rejected_before_audit(self):
        with sqlite3.connect(self.fx.path) as db:
            db.execute("UPDATE handoffs SET acknowledgment=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.record()

    def test_missing_source_handoff_rejected(self):
        with sqlite3.connect(self.fx.path) as db:
            db.execute("DELETE FROM handoffs")
        with self.assertRaises(EvidenceRejected):
            self.record()

    def test_initialization_does_not_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_full_file_restore_denied_by_new_external_pin(self):
        old_bytes = self.path.read_bytes()
        result = self.record()
        self.pin = result["latest_digest"]
        self.path.write_bytes(old_bytes)
        with self.assertRaises(EvidenceRejected):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
