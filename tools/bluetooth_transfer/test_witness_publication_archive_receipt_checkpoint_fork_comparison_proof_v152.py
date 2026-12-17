"""v15.2 signed comparison of two independently replayed received registers."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_fork_handoff_compare_v151 import (
    VerifiedReceivedIncidentCompareTests,
)
from witness_publication_archive_receipt_checkpoint_fork_comparison_proof_v152 import (
    create_comparison, verify_comparison,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class DualAuditorIncidentComparisonProofTests(unittest.TestCase):
    def setUp(self):
        fixture = VerifiedReceivedIncidentCompareTests(
            methodName="test_two_independently_signed_divergent_genesis_successors")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        self.first = fixture.first
        self.second = fixture.fork_side()
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.proof = self.sign()

    def sign(self, **changes):
        args = dict(first=self.first, second=self.second,
                    nonce=NONCE, auditors=self.keys)
        args.update(changes)
        return create_comparison(**args)

    def verify(self, proof=None, **changes):
        raw = self.proof if proof is None else proof
        args = dict(raw=raw, independent_proof_digest=digest(raw),
                    first=self.first, second=self.second,
                    nonce=NONCE, trusted_auditors=self.roster)
        args.update(changes)
        return verify_comparison(**args)

    def test_signed_genuine_verified_incident_registry_fork(self):
        result = self.verify()
        self.assertEqual(result["status"],
                         "VERIFIED_PINNED_DUAL_WITNESS_INCIDENT_REGISTER_COMPARISON")
        self.assertEqual(result["classification"],
                         "CONFLICTING_VERIFIED_INCIDENT_REGISTER_SUCCESSORS")
        self.assertEqual(result["shared_events"], 0)
        self.assertNotEqual(result["first_head"], result["second_head"])
        self.assertEqual(result["authorization"], "DENY")

    def test_two_independently_trusted_auditors(self):
        self.assertEqual(set(json.loads(self.proof)["signatures"]), set(self.roster))

    def test_reproducible_signed_comparison(self):
        self.assertEqual(self.proof, self.sign())

    def test_identical_received_registers_signed_as_matching(self):
        raw = self.sign(second=self.first)
        result = self.verify(proof=raw, second=self.first)
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_INCIDENT_REGISTERS")

    def test_valid_history_prefix_signed_as_extension(self):
        empty = self.fx.empty_side()
        raw = self.sign(first=empty, second=self.first)
        result = self.verify(proof=raw, first=empty, second=self.first)
        self.assertEqual(result["classification"],
                         "VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION")

    def test_swapping_original_branches_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(first=self.second, second=self.first)

    def test_wrong_independent_proof_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_proof_digest=ZERO)

    def test_wrong_original_bundle_pin_denied(self):
        changed = dict(self.second)
        changed["independently_pinned_bundle_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_missing_original_fork_incident_denied(self):
        changed = dict(self.second)
        changed["original_incidents"] = []
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_forged_first_comparison_signature_denied(self):
        document = json.loads(self.proof)
        document["signatures"][next(iter(document["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(document))

    def test_missing_second_comparison_signature_denied(self):
        document = json.loads(self.proof)
        document["signatures"].pop(next(iter(document["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(document))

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

    def test_mutated_comparison_classification_denied(self):
        document = json.loads(self.proof)
        document["classification"] = "MATCHING_VERIFIED_INCIDENT_REGISTERS"
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(document))

    def test_mutated_shared_prefix_head_denied(self):
        document = json.loads(self.proof)
        document["shared_head"] = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(document))

    def test_mutated_source_database_digest_denied(self):
        document = json.loads(self.proof)
        document["second_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=serialize(document))

    def test_noncanonical_record_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(proof=self.proof + b" ")

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)


if __name__ == "__main__":
    unittest.main()
