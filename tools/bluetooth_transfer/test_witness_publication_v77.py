"""PALACO v7.7 external journal publication reconciliation regressions."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_custody_journal_v76 import CustodyJournalTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_custody_journal_v76 import ZERO
from witness_publication_v77 import inspect, sign


class PublicationTests(unittest.TestCase):
    def setUp(self):
        # Reuse the v7.6 FIXTURE without inheriting its test methods.
        self.fx = CustodyJournalTests(methodName="test_initial_journal")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.private = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.publishers = {public_id(k.public_key()): k.public_key()
                           for k in self.private}

    def record(self, letter):
        previous = self.fx.anchor
        self.fx.stage(letter)
        result = self.fx.record()
        return previous, result

    def receipts(self, previous, result, signers=(0, 1)):
        return [sign(result["ordinal"], result["generation"], previous,
                     result["latest_digest"], self.private[i]) for i in signers]

    def check(self, anchor, receipts, publishers=None):
        return inspect(self.fx.journal, anchor, self.fx.custodians,
                       receipts, self.publishers if publishers is None else publishers)

    def test_empty_genesis_anchored(self):
        self.assertEqual(self.check(ZERO, [])["status"], "ANCHORED")

    def test_one_pending_publication(self):
        previous, result = self.record("c")
        received = self.check(previous, self.receipts(previous, result))
        self.assertEqual(received["status"], "PENDING_EXTERNAL_PUBLICATION")
        self.assertEqual(received["authorization"], "DENY")

    def test_three_signers_agree(self):
        previous, result = self.record("c")
        self.assertEqual(self.check(previous, self.receipts(
            previous, result, (0, 1, 2)))["authorization"], "DENY")

    def test_already_anchored(self):
        previous, result = self.record("c")
        self.assertEqual(self.check(result["latest_digest"], [])["status"],
                         "ANCHORED")

    def test_missing_quorum_denied(self):
        previous, result = self.record("c")
        with self.assertRaises(EvidenceRejected):
            self.check(previous, self.receipts(previous, result, (0,)))

    def test_duplicate_signer_denied(self):
        previous, result = self.record("c")
        with self.assertRaises(EvidenceRejected):
            self.check(previous, self.receipts(previous, result, (0, 0)))

    def test_conflicting_third_receipt_denied(self):
        previous, result = self.record("c")
        receipts = self.receipts(previous, result)
        receipts.append(sign(result["ordinal"], result["generation"],
                             previous, "f" * 64, self.private[2]))
        with self.assertRaises(EvidenceRejected):
            self.check(previous, receipts)

    def test_wrong_signer_denied(self):
        previous, result = self.record("c")
        receipts = self.receipts(previous, result, (0,))
        receipts.append(sign(result["ordinal"], result["generation"], previous,
                             result["latest_digest"], Ed25519PrivateKey.generate()))
        with self.assertRaises(EvidenceRejected):
            self.check(previous, receipts)

    def test_bad_signature_denied(self):
        previous, result = self.record("c")
        receipts = self.receipts(previous, result)
        changed = json.loads(receipts[1])
        changed["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.check(previous, [receipts[0], serialize(changed)])

    def test_more_than_one_unpublished_generation_denied(self):
        self.record("c")
        self.fx.external = self.fx.digest
        self.fx.roots = self.fx.new_roots(2)
        previous, result = self.record("d")
        with self.assertRaises(EvidenceRejected):
            self.check(ZERO, self.receipts(previous, result))

    def test_unknown_external_fork_denied(self):
        previous, result = self.record("c")
        with self.assertRaises(EvidenceRejected):
            self.check("f" * 64, self.receipts(previous, result))

    def test_history_mutation_denied(self):
        previous, result = self.record("c")
        with sqlite3.connect(self.fx.journal) as con:
            con.execute("UPDATE entries SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.check(previous, self.receipts(previous, result))

    def test_anchored_with_receipts_denied(self):
        previous, result = self.record("c")
        with self.assertRaises(EvidenceRejected):
            self.check(result["latest_digest"], self.receipts(previous, result))

    def test_unpinned_publisher_denied(self):
        previous, result = self.record("c")
        wrong = dict(self.publishers)
        key = next(iter(wrong))
        wrong[key] = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.check(previous, self.receipts(previous, result), wrong)

    def test_duplicate_json_fields_denied(self):
        previous, result = self.record("c")
        receipts = self.receipts(previous, result)
        changed = receipts[0].replace(
            b'"authorization":"DENY"',
            b'"authorization":"DENY","authorization":"ALLOW"')
        with self.assertRaises(EvidenceRejected):
            self.check(previous, [changed, receipts[1]])


if __name__ == "__main__":
    unittest.main()
