"""v16.0 independent dual-auditor comparison-proof ledger attestation regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_comparison_proof_ledger_compare_v159 import (
    IndependentlyReceivedComparisonProofLedgersTests,
)
from witness_publication_archive_receipt_comparison_proof_ledger_attestation_v160 import (
    create_proof, verify_proof,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "a" * 64


class DualAuditorComparisonProofLedgerAttestationTests(unittest.TestCase):
    def setUp(self):
        fixture = IndependentlyReceivedComparisonProofLedgersTests(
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
                         "VERIFIED_PINNED_DUAL_WITNESS_COMPARISON_PROOF_LEDGER_ATTESTATION")
        self.assertEqual(result["classification"],
                         "CONFLICTING_VERIFIED_COMPARISON_PROOF_LEDGER_SUCCESSORS")
        self.assertEqual(result["shared_events"], 0)
        self.assertNotEqual(result["first_head"], result["second_head"])
        self.assertEqual(result["authorization"], "DENY")

    def test_exact_two_distinct_original_auditors(self):
        self.assertEqual(set(json.loads(self.proof)["signatures"]), set(self.roster))

    def test_deterministic_signed_proof(self):
        self.assertEqual(self.proof, self.sign())

    def test_matching_history_is_not_classified_as_fork(self):
        raw = self.sign(second=self.first)
        outcome = self.verify(proof=raw, second=self.first)
        self.assertEqual(outcome["classification"], "MATCHING_VERIFIED_COMPARISON_PROOF_LEDGERS")

    def test_signed_valid_prefix_extension(self):
        empty = self.fx.empty_side()
        raw = self.sign(first=empty, second=self.first)
        outcome = self.verify(proof=raw, first=empty, second=self.first)
        self.assertEqual(outcome["classification"],
                         "VERIFIED_COMPARISON_PROOF_LEDGER_PREFIX_EXTENSION")

    def test_order_of_original_archives_is_signed(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(first=self.second, second=self.first)

    def test_wrong_independent_proof_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_proof_digest=ZERO)

    def test_wrong_first_bundle_pin_denied(self):
        changed = dict(self.first)
        changed["independent_bundle_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(first=changed)

    def test_wrong_second_sqlite_pin_denied(self):
        changed = dict(self.second)
        changed["independent_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_original_historical_head_tampering_denied(self):
        changed = dict(self.second)
        changed["independent_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_missing_original_comparison_evidence_denied(self):
        changed = dict(self.second)
        changed["original_comparisons"] = []
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_forged_one_auditor_signature_denied(self):
        doc = json.loads(self.proof)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))

    def test_missing_one_auditor_signature_denied(self):
        doc = json.loads(self.proof)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))

    def test_untrusted_auditor_denied(self):
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        outsider = Ed25519PrivateKey.generate().public_key()
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(trusted_auditors=changed)

    def test_duplicate_auditor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(auditors=(self.keys[0], self.keys[0]))

    def test_mutated_classification_denied(self):
        doc = json.loads(self.proof)
        doc["classification"] = "MATCHING_VERIFIED_COMPARISON_PROOF_LEDGERS"
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))

    def test_mutated_shared_head_denied(self):
        doc = json.loads(self.proof)
        doc["shared_head"] = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))

    def test_mutated_source_digest_denied(self):
        doc = json.loads(self.proof)
        doc["first_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(doc))

    def test_noncanonical_signed_proof_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=self.proof + b" ")

    def test_wrong_proof_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="b" * 64)


if __name__ == "__main__":
    unittest.main()
