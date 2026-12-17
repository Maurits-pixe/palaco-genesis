"""v7.4 interrupted-publication custody, conflict and rollback regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verify_scm_ci_incident import EvidenceRejected
from witness_checkpoint_v70 import sign as sign_genesis
from witness_continuity_v63 import public_id, serialize
from witness_multigeneration_v73 import (
    digest, sign, initialize, advance,
)
from witness_recovery_v74 import (
    sign_receipt, verify_receipts, inspect_recovery,
)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.register = Path(temporary.name) / "register.sqlite3"
        self.signer = Ed25519PrivateKey.generate()
        self.initial = {"sequence": 1, "head": "b" * 64, "root_id": "a" * 64}
        self.genesis = sign_genesis(self.initial, self.signer)
        self.genesis_digest = digest(self.genesis)
        initialize(self.register, self.genesis, self.signer.public_key(),
                   self.genesis_digest)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.custodians = {public_id(k.public_key()): k.public_key()
                          for k in self.keys}
        self.current = self.initial
        self.raw = self.genesis
        self.digest = self.genesis_digest
        self.generation = 0

    def next(self, letter):
        old_digest = self.digest
        next_state = {"sequence": self.current["sequence"] + 1,
                      "head": letter * 64, "root_id": self.initial["root_id"]}
        successor = sign(self.raw, self.current, self.generation + 1,
                         next_state, self.signer)
        advance(self.register, successor, self.signer.public_key(),
                self.genesis_digest, old_digest)
        self.raw = successor
        self.current = next_state
        self.digest = digest(successor)
        self.generation += 1
        return old_digest

    def receipts(self, previous, current=None, signers=(0, 1)):
        state = self.current if current is None else current
        return [sign_receipt(self.generation, previous, self.digest, state,
                             self.keys[i]) for i in signers]

    def verify(self, anchor, receipts):
        return inspect_recovery(self.register, self.signer.public_key(),
                                self.genesis_digest, anchor, receipts,
                                self.custodians)

    def test_already_anchored_genesis(self):
        result = self.verify(self.genesis_digest, [])
        self.assertEqual(result["status"], "ANCHORED")
        self.assertEqual(result["authorization"], "DENY")

    def test_already_anchored_second_generation(self):
        self.next("c")
        self.next("d")
        self.assertEqual(self.verify(self.digest, [])["status"], "ANCHORED")

    def test_one_pending_publication_2_of_3(self):
        previous = self.next("c")
        result = self.verify(previous, self.receipts(previous))
        self.assertEqual(result["status"], "PENDING_EXTERNAL_PUBLICATION")
        self.assertEqual(result["decision"], "HOLD")

    def test_one_pending_publication_3_of_3(self):
        previous = self.next("c")
        self.assertEqual(self.verify(previous, self.receipts(
            previous, signers=(0, 1, 2)))["authorization"], "DENY")

    def test_pending_later_generation(self):
        self.next("c")
        previous = self.next("d")
        self.assertEqual(self.verify(previous, self.receipts(previous))["generation"], 2)

    def test_single_receipt_denied(self):
        previous = self.next("c")
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, self.receipts(previous, signers=(0,)))

    def test_duplicate_custodian_denied(self):
        previous = self.next("c")
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, self.receipts(previous, signers=(0, 0)))

    def test_unauthorized_custodian_denied(self):
        previous = self.next("c")
        forged = sign_receipt(self.generation, previous, self.digest,
                              self.current, Ed25519PrivateKey.generate())
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, [self.receipts(previous)[0], forged])

    def test_wrong_head_attestation_denied(self):
        previous = self.next("c")
        wrong = dict(self.current)
        wrong["head"] = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, [self.receipts(previous)[0],
                                   self.receipts(previous, wrong, (1,))[0]])

    def test_bad_signature_denied(self):
        previous = self.next("c")
        receipts = self.receipts(previous)
        broken = json.loads(receipts[1])
        broken["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, [receipts[0], serialize(broken)])

    def test_two_generations_behind_denied_even_with_receipts(self):
        self.next("c")
        previous = self.next("d")
        with self.assertRaises(EvidenceRejected):
            self.verify(self.genesis_digest, self.receipts(previous))

    def test_unrecognized_external_fork_denied(self):
        previous = self.next("c")
        with self.assertRaises(EvidenceRejected):
            self.verify("f" * 64, self.receipts(previous))

    def test_anchored_head_with_unexpected_receipts_denied(self):
        previous = self.next("c")
        with self.assertRaises(EvidenceRejected):
            self.verify(self.digest, self.receipts(previous))

    def test_missing_historical_generation_denied(self):
        self.next("c")
        previous = self.next("d")
        with sqlite3.connect(self.register) as db:
            db.execute("DELETE FROM checkpoint_events WHERE generation=1")
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, self.receipts(previous))

    def test_replaced_history_denied(self):
        previous = self.next("c")
        with sqlite3.connect(self.register) as db:
            db.execute("UPDATE checkpoint_events SET raw=x'0102' WHERE generation=1")
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, self.receipts(previous))

    def test_duplicate_json_key_denied(self):
        previous = self.next("c")
        raw = self.receipts(previous)[0].replace(
            b'"authorization":"DENY"',
            b'"authorization":"DENY","authorization":"ALLOW"')
        with self.assertRaises(EvidenceRejected):
            self.verify(previous, [raw, self.receipts(previous)[1]])


if __name__ == "__main__":
    unittest.main()
