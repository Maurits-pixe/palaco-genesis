"""v13.9 signed comparison receipts, anti-replay and historical pins."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_signer_compare_v138 import (
    IndependentlyReplayedSignerComparisonTests,
)
from witness_publication_archive_receipt_comparison_receipts_v139 import (
    create_receipt, verify_receipt, replay_receipts,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "f" * 64


class DualWitnessedHistoricalComparisonTests(unittest.TestCase):
    def setUp(self):
        fx = IndependentlyReplayedSignerComparisonTests(
            methodName="test_equal_fully_verified_reports")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.first = fx.side()
        self.second = fx.side()
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.raw = self.sign()

    def sign(self, **changes):
        args = dict(first=self.first, second=self.second, sequence=1,
                    previous_digest=ZERO, nonce=NONCE, custodians=self.keys)
        args.update(changes)
        return create_receipt(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = dict(raw=signed, independent_receipt_digest=digest(signed),
                    first=self.first, second=self.second, sequence=1,
                    previous_digest=ZERO, nonce=NONCE,
                    independently_trusted_custodians=self.roster)
        args.update(changes)
        return verify_receipt(**args)

    def test_signed_comparison_reverified(self):
        checked = self.verify()
        self.assertEqual(checked["status"],
                         "VERIFIED_PINNED_DUAL_WITNESSED_HISTORICAL_COMPARISON")
        self.assertEqual(checked["classification"],
                         "MATCHING_VERIFIED_HISTORICAL_REPORTS")
        self.assertEqual(checked["authorization"], "DENY")

    def test_reproducible_receipt(self):
        self.assertEqual(self.raw, self.sign())

    def test_single_event_history_high_water(self):
        checked = replay_receipts(
            [self.raw], [dict(first=self.first, second=self.second, nonce=NONCE)],
            digest(self.raw), 1, self.roster)
        self.assertEqual(checked["entries"], 1)
        self.assertEqual(checked["latest_digest"], digest(self.raw))

    def test_empty_anchored_history(self):
        checked = replay_receipts([], [], ZERO, 0, self.roster)
        self.assertEqual(checked["entries"], 0)

    def test_missing_independent_receipt_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_receipt_digest=ZERO)

    def test_wrong_predecessor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(previous_digest="a" * 64)

    def test_wrong_sequence_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(sequence=2)

    def test_nonce_replay_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_duplicate_custodian_cannot_issue(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.keys[0], self.keys[0]))

    def test_untrusted_custodian_denied(self):
        other = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        changed[public_id(other)] = other
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_custodians=changed)

    def test_missing_custodian_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_forged_custodian_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_tampered_classification_denied(self):
        changed = json.loads(self.raw)
        changed["classification"] = "DIVERGENT_VERIFIED_HISTORICAL_SIGNER_VIEWS"
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_tampered_report_digest_denied(self):
        changed = json.loads(self.raw)
        changed["second_report"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_forged_second_original_signer_report_denied(self):
        changed = json.loads(self.fx.fx.raw)
        changed["signers"].pop()
        with self.assertRaises(EvidenceRejected):
            self.verify(second=self.fx.side(raw=serialize(changed)))

    def test_stale_historical_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            replay_receipts(
                [self.raw], [dict(first=self.first, second=self.second, nonce=NONCE)],
                ZERO, 1, self.roster)

    def test_truncated_historical_receipts_denied(self):
        with self.assertRaises(EvidenceRejected):
            replay_receipts([], [], digest(self.raw), 1, self.roster)

    def test_historical_pair_reuse_denied(self):
        second = self.sign(sequence=2, previous_digest=digest(self.raw),
                           nonce="b" * 64)
        with self.assertRaises(EvidenceRejected):
            replay_receipts(
                [self.raw, second],
                [dict(first=self.first, second=self.second, nonce=NONCE),
                 dict(first=self.first, second=self.second, nonce="b" * 64)],
                digest(second), 2, self.roster)

    def test_historical_nonce_reuse_denied(self):
        second = self.sign(sequence=2, previous_digest=digest(self.raw),
                           nonce=NONCE)
        with self.assertRaises(EvidenceRejected):
            replay_receipts(
                [self.raw, second],
                [dict(first=self.first, second=self.second, nonce=NONCE),
                 dict(first=self.first, second=self.second, nonce=NONCE)],
                digest(second), 2, self.roster)

    def test_wrong_historical_sequence_denied(self):
        with self.assertRaises(EvidenceRejected):
            replay_receipts(
                [self.sign(sequence=2)], [dict(first=self.first, second=self.second, nonce=NONCE)],
                digest(self.raw), 1, self.roster)

    def test_noncanonical_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
