"""v13.7 complete historical actual-signer report and pin regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_epoch_governor_signatures_v136 import (
    ActualEpochGovernorSignatureTests,
)
from witness_publication_archive_receipt_signer_report_v137 import (
    _inventory, create_report, verify_report,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class CompleteHistoricalSignerReportTests(unittest.TestCase):
    def setUp(self):
        fx = ActualEpochGovernorSignatureTests(
            methodName="test_both_claims_both_actual_governors")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.signers = fx.fx.fx.fx.governors
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "participation": self.fx.fx.raw,
            "governor_evidence": self.fx.raw,
            "signers": self.signers,
        }
        args.update(changes)
        return create_report(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        prior = {
            "coverage": self.fx.fx.fx.raw,
            "independent_coverage_digest": digest(self.fx.fx.fx.raw),
            "v132_verification_args": self.fx.fx.fx.fx._v132_args(),
            "trusted_genesis": self.fx.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.fx.fx.fx.root,
            "pinned_transition_head": self.fx.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
            "certificates": self.fx.fx.fx.certificates,
            "independent_certificate_pins": self.fx.fx.fx.pins,
        }
        args = {
            "independently_pinned_report_digest": digest(signed),
            "participation": self.fx.fx.raw,
            "independently_pinned_v135_digest": digest(self.fx.fx.raw),
            "governor_evidence": self.fx.raw,
            "independently_pinned_v136_digest": digest(self.fx.raw),
            "v136_verification_args": {
                "participation_verification_args": prior,
                "v132_verification_args": self.fx.fx.fx.fx._v132_args(),
                "original_source_descriptors": self.fx.fx.fx.fx.sources,
            },
            "v132_zip": self.fx.fx.fx.fx.fx.raw,
            "trusted_genesis": self.fx.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.fx.fx.fx.root,
            "pinned_transition_head": self.fx.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
        }
        args.update(changes)
        return verify_report(signed, **args)

    def test_complete_real_signer_report(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_COMPLETE_HISTORICAL_SIGNER_REPORT")
        self.assertEqual(result["signatures"], 8)
        self.assertEqual(result["authorization"], "DENY")

    def test_distinct_historic_roles(self):
        _, items = _inventory(self.fx.fx.raw, self.fx.raw)
        roles = {entry["role"] for entry in items}
        self.assertEqual(roles, {"checkpoint_custodians",
                                 "receipt_custodians",
                                 "old_governor", "new_governor"})

    def test_report_determinism(self):
        self.assertEqual(self.raw, self.sign())

    def test_missing_independent_report_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_report_digest=ZERO)

    def test_missing_independent_v135_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v135_digest=ZERO)

    def test_missing_independent_v136_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v136_digest=ZERO)

    def test_wrong_governance_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pinned_transition_head=ZERO)

    def test_removed_actual_signer_denied(self):
        changed = json.loads(self.raw)
        changed["signers"].pop()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_added_unapproved_signer_denied(self):
        changed = json.loads(self.raw)
        changed["signers"].append(changed["signers"][-1])
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_modified_signature_digest_denied(self):
        changed = json.loads(self.raw)
        changed["signers"][0]["signature_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_missing_governor_attestation_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_forged_governor_attestation_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_duplicate_governor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(signers=(self.signers[0], self.signers[0]))

    def test_untrusted_governor_denied(self):
        candidate = self.sign(signers=(self.signers[0], Ed25519PrivateKey.generate()))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=candidate)

    def test_substituted_original_v136_denied(self):
        changed = json.loads(self.fx.raw)
        changed["transitions"].pop()
        with self.assertRaises(EvidenceRejected):
            self.verify(governor_evidence=serialize(changed))

    def test_source_index_tampering_denied(self):
        changed = json.loads(self.raw)
        changed["source_index"] = 2
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_noncanonical_report_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
