"""v16.4 independently signed attestation-register comparisons."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_witness_publication_archive_receipt_attestation_history_compare_v163 as fixtures
from witness_publication_archive_receipt_attestation_history_proof_v164 import (
    create_proof, verify_proof,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "a" * 64


class DualAuditorAttestationRegisterComparisonTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.IndependentlyReceivedAttestationHistoriesTests(
            methodName="test_two_valid_different_first_signed_comparison_events")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        self.first = fixture.first
        self.second = fixture.conflicting_side()
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.proof = self.sign()

    def sign(self, **changes):
        args = dict(first=self.first, second=self.second,
                    nonce=NONCE, auditors=self.keys)
        args.update(changes)
        return create_proof(**args)

    def verify(self, proof=None, **changes):
        raw = self.proof if proof is None else proof
        args = dict(raw=raw, independent_proof_digest=digest(raw),
                    first=self.first, second=self.second, nonce=NONCE,
                    trusted_auditors=self.roster)
        args.update(changes)
        return verify_proof(**args)

    def test_signed_genuine_comparison_history_fork(self):
        result = self.verify()
        self.assertEqual(result["status"],
                         "VERIFIED_PINNED_DUAL_WITNESS_ATTESTATION_REGISTER_ATTESTATION")
        self.assertEqual(result["classification"],
                         "CONFLICTING_VERIFIED_ATTESTATION_REGISTER_SUCCESSORS")
        self.assertEqual(result["shared_events"], 0)
        self.assertNotEqual(result["first_head"], result["second_head"])
        self.assertEqual(result["authorization"], "DENY")



    def test_matching_history_is_not_classified_as_fork(self):
        raw = self.sign(second=self.first)
        outcome = self.verify(proof=raw, second=self.first)
        self.assertEqual(outcome["classification"], "MATCHING_VERIFIED_ATTESTATION_REGISTERS")

    def test_signed_valid_prefix_extension(self):
        empty = self.fx.empty_side()
        raw = self.sign(first=empty, second=self.first)
        outcome = self.verify(proof=raw, first=empty, second=self.first)
        self.assertEqual(outcome["classification"],
                         "VERIFIED_ATTESTATION_REGISTER_PREFIX_EXTENSION")

    def test_order_of_original_archives_is_signed(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(first=self.second, second=self.first)

    def test_wrong_independent_proof_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_proof_digest=ZERO)





    def test_forged_one_auditor_signature_denied(self):
        doc = json.loads(self.proof)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))



    def test_duplicate_auditor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(auditors=(self.keys[0], self.keys[0]))

    def test_mutated_classification_denied(self):
        doc = json.loads(self.proof)
        doc["classification"] = "MATCHING_VERIFIED_ATTESTATION_REGISTERS"
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))





    def test_source_role_reuse_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(auditors=(self.fx.fx.recipients[0], self.keys[1]))

    def test_boolean_count_substitution_denied(self):
        doc = json.loads(self.proof)
        self.assertEqual(doc["first_count"], 1)
        doc["first_count"] = True
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))


if __name__ == "__main__":
    unittest.main()
