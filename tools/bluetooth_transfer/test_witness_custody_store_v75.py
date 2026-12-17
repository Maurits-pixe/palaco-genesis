"""PALACO v7.5 isolated custody roots and evidence-conflict regressions."""
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_recovery_v74 import RecoveryTests
from witness_checkpoint_v70 import sign as sign_genesis
from witness_multigeneration_v73 import digest, initialize as initialize_history
from witness_continuity_v63 import public_id
from verify_scm_ci_incident import EvidenceRejected
from witness_recovery_v74 import sign_receipt
from witness_custody_store_v75 import collect, deposit, inspect


class StoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.register = Path(temporary.name) / "register.sqlite3"
        self.signer = Ed25519PrivateKey.generate()
        self.initial = {"sequence": 1, "head": "b" * 64, "root_id": "a" * 64}
        self.genesis = sign_genesis(self.initial, self.signer)
        self.genesis_digest = digest(self.genesis)
        initialize_history(self.register, self.genesis, self.signer.public_key(),
                           self.genesis_digest)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.custodians = {public_id(k.public_key()): k.public_key()
                          for k in self.keys}
        self.current = self.initial
        self.raw = self.genesis
        self.digest = self.genesis_digest
        self.generation = 0
        self.roots = tuple(self.register.parent / ("custodian-" + str(i))
                           for i in range(3))
        for p in self.roots:
            p.mkdir()
        self.prior = RecoveryTests.next(self, "c")

    def put(self, signers=(0, 1), state=None):
        for i in signers:
            receipt = sign_receipt(self.generation, self.prior, self.digest,
                                   self.current if state is None else state,
                                   self.keys[i])
            deposit(self.roots[i], receipt)

    def check(self):
        return inspect(self.register, self.signer.public_key(),
                       self.genesis_digest, self.prior, self.roots, self.custodians)

    def test_two_distinct_custodians(self):
        self.put()
        result = self.check()
        self.assertEqual(result["status"], "PENDING_EXTERNAL_PUBLICATION")
        self.assertEqual(result["authorization"], "DENY")

    def test_three_agreeing_custodians(self):
        self.put((0, 1, 2))
        self.assertEqual(self.check()["authorization"], "DENY")

    def test_unfinished_deposit_denied(self):
        self.put((0,))
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_duplicate_deposit_denied(self):
        self.put((0,))
        with self.assertRaises(EvidenceRejected):
            self.put((0,))

    def test_conflicting_third_custodian_denied(self):
        self.put()
        other = dict(self.current)
        other["head"] = "f" * 64
        deposit(self.roots[2], sign_receipt(
            self.generation, self.prior, self.digest, other, self.keys[2]))
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_unknown_key_denied(self):
        self.put((0,))
        deposit(self.roots[1], sign_receipt(
            self.generation, self.prior, self.digest,
            self.current, Ed25519PrivateKey.generate()))
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_same_identity_in_two_roots_denied(self):
        self.put((0,))
        deposit(self.roots[1], (self.roots[0] / "checkpoint-receipt.json").read_bytes())
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_missing_root_denied(self):
        self.put()
        self.roots[2].rmdir()
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_duplicate_root_denied(self):
        self.put()
        with self.assertRaises(EvidenceRejected):
            collect((self.roots[0], self.roots[0], self.roots[1]), self.custodians)

    def test_unexpected_file_denied(self):
        self.put()
        (self.roots[2] / "hidden.txt").write_text("unexpected")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_tampered_existing_receipt_denied(self):
        self.put()
        p = self.roots[1] / "checkpoint-receipt.json"
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_wrong_external_anchor_denied(self):
        self.put()
        with self.assertRaises(EvidenceRejected):
            inspect(self.register, self.signer.public_key(),
                    self.genesis_digest, "f" * 64, self.roots, self.custodians)

    def test_anchored_not_reauthorized_by_receipts(self):
        self.put()
        with self.assertRaises(EvidenceRejected):
            inspect(self.register, self.signer.public_key(),
                    self.genesis_digest, self.digest, self.roots, self.custodians)


if __name__ == "__main__":
    unittest.main()
