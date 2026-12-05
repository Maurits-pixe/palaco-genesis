"""v13.8 independent replay before historical signer comparison regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_signer_report_v137 import (
    CompleteHistoricalSignerReportTests,
)
from witness_publication_archive_receipt_signer_compare_v138 import (
    compare_independently_verified_reports,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class IndependentlyReplayedSignerComparisonTests(unittest.TestCase):
    def setUp(self):
        fx = CompleteHistoricalSignerReportTests(
            methodName="test_complete_real_signer_report")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx

    def side(self, raw=None, **changes):
        fx = self.fx
        original = fx.raw if raw is None else raw
        prior = {
            "coverage": fx.fx.fx.fx.raw,
            "independent_coverage_digest": digest(fx.fx.fx.fx.raw),
            "v132_verification_args": fx.fx.fx.fx.fx._v132_args(),
            "trusted_genesis": fx.fx.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": fx.fx.fx.fx.fx.root,
            "pinned_transition_head": fx.fx.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
            "certificates": fx.fx.fx.fx.certificates,
            "independent_certificate_pins": fx.fx.fx.fx.pins,
        }
        args = {
            "raw": original,
            "independently_pinned_report_digest": digest(original),
            "participation": fx.fx.fx.raw,
            "independently_pinned_v135_digest": digest(fx.fx.fx.raw),
            "governor_evidence": fx.fx.raw,
            "independently_pinned_v136_digest": digest(fx.fx.raw),
            "v136_verification_args": {
                "participation_verification_args": prior,
                "v132_verification_args": fx.fx.fx.fx.fx._v132_args(),
                "original_source_descriptors": fx.fx.fx.fx.fx.sources,
            },
            "v132_zip": fx.fx.fx.fx.fx.fx.raw,
            "trusted_genesis": fx.fx.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": fx.fx.fx.fx.fx.root,
            "pinned_transition_head": fx.fx.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
        }
        args.update(changes)
        return args

    def test_equal_fully_verified_reports(self):
        result = compare_independently_verified_reports(self.side(), self.side())
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_HISTORICAL_REPORTS")
        self.assertEqual(result["first_signers"], 8)
        self.assertEqual(result["authorization"], "DENY")

    def test_same_original_evidence_different_signed_attestors(self):
        other = self.fx.sign(signers=(self.fx.fx.fx.fx.fx.fx.key_a,
                                      self.fx.fx.fx.fx.fx.fx.key_c))
        result = compare_independently_verified_reports(self.side(),
                                                         self.side(raw=other))
        self.assertEqual(result["classification"],
                         "MATCHING_HISTORICAL_SIGNATURES_DIFFERENT_ATTESTATIONS")
        self.assertNotEqual(result["first_digest"], result["second_digest"])

    def test_stale_first_pin_fails_closed(self):
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(independently_pinned_report_digest=ZERO), self.side())

    def test_stale_second_pin_fails_closed(self):
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(independently_pinned_report_digest=ZERO))

    def test_bad_governor_signature_is_not_comparable(self):
        changed = json.loads(self.fx.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(raw=serialize(changed)))

    def test_omitted_original_signer_is_not_comparable(self):
        changed = json.loads(self.fx.raw)
        changed["signers"].pop()
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(raw=serialize(changed)))

    def test_wrong_governance_head_cannot_count_as_split_view(self):
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(pinned_transition_head=ZERO))

    def test_missing_original_v136_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(independently_pinned_v136_digest=ZERO))

    def test_missing_historical_report_field_denied(self):
        first = self.side()
        first.pop("trusted_genesis")
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(first, self.side())

    def test_unexpected_comparison_override_denied(self):
        first = self.side()
        first["authorization"] = "ALLOW"
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(first, self.side())

    def test_noncanonical_second_report_denied(self):
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_reports(
                self.side(), self.side(raw=self.fx.raw + b" "))


if __name__ == "__main__":
    unittest.main()
