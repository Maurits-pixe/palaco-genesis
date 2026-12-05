"""v13.3 governance-to-real-proof-role verification security regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_governance_bundle_v132 import (
    PortableGovernanceTimelineTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_governance_bundle_v132 import genesis_bytes
from witness_publication_archive_receipt_governance_role_binding_v133 import (
    sign_role_binding, verify_role_binding,
)


class HistoricalProofRoleBindingTests(unittest.TestCase):
    def setUp(self):
        fx = PortableGovernanceTimelineTests(
            methodName="test_verified_portable_governance")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.sources = fx.fx.sources
        self.checkpoint = self.sources[0]
        self.role = "checkpoint_custodians"
        self.key_id = sorted(self.checkpoint[self.role])[0]
        self.governors = (fx.key_a, fx.key_b)
        self.root = digest(genesis_bytes(fx.genesis))
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "v132_digest": digest(self.fx.raw),
            "genesis_digest": self.root,
            "governance_head": self.fx.head,
            "source": self.checkpoint,
            "source_index": 0,
            "role": self.role,
            "proof_identity": self.key_id,
            "active_governance_keys": self.fx.genesis,
            "governors": self.governors,
        }
        args.update(changes)
        return sign_role_binding(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        v132_args = {
            "independently_pinned_v132_digest": digest(self.fx.raw),
            "independently_pinned_v131_digest": digest(self.fx.fx.raw),
            "independently_trusted_genesis": self.fx.genesis,
            "independently_pinned_genesis_digest": self.root,
            "independently_pinned_transition_head": self.fx.head,
            "independently_pinned_transition_count": 1,
            "independently_trusted_custodians": self.fx.roster,
            "nonce": "e" * 64,
            "inner_v131_verification_args": self.fx.inner_args,
            "checkpoint_sequence": 1,
        }
        args = {
            "independently_pinned_role_digest": digest(signed),
            "v132_zip": self.fx.raw,
            "v132_verification_args": v132_args,
            "original_source_descriptors": self.sources,
            "independently_trusted_genesis": self.fx.genesis,
            "independently_pinned_genesis_digest": self.root,
            "independently_pinned_transition_head": self.fx.head,
            "independently_pinned_transition_count": 1,
        }
        args.update(changes)
        return verify_role_binding(signed, **args)

    def test_role_bound_to_real_historic_checkpoint_signer(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_GOVERNANCE_TO_PROOF_ROLE")
        self.assertEqual(result["proof_key_id"], self.key_id)
        self.assertEqual(result["epoch_sequence"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_original_custodian_role_can_be_bound(self):
        other = self.sign(role="receipt_custodians",
                          proof_identity=sorted(self.checkpoint["receipt_custodians"])[0])
        result = self.verify(raw=other)
        self.assertEqual(result["source_role"], "receipt_custodians")

    def test_missing_independent_role_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_role_digest=ZERO)

    def test_untrusted_v132_pin(self):
        wrong = self._v132_args()
        wrong["independently_pinned_v132_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_verification_args=wrong)

    def _v132_args(self):
        return {
            "independently_pinned_v132_digest": digest(self.fx.raw),
            "independently_pinned_v131_digest": digest(self.fx.fx.raw),
            "independently_trusted_genesis": self.fx.genesis,
            "independently_pinned_genesis_digest": self.root,
            "independently_pinned_transition_head": self.fx.head,
            "independently_pinned_transition_count": 1,
            "independently_trusted_custodians": self.fx.roster,
            "nonce": "e" * 64,
            "inner_v131_verification_args": self.fx.inner_args,
            "checkpoint_sequence": 1,
        }

    def test_wrong_governance_history_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_transition_head=ZERO)

    def test_wrong_genesis_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_genesis_digest=ZERO)

    def test_future_epoch_cannot_retroactively_authorize_old_source(self):
        wrong = self._v132_args()
        wrong["checkpoint_sequence"] = 2
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_verification_args=wrong)

    def test_governor_added_only_later_cannot_sign_earlier_role(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(self.fx.key_a, self.fx.key_d))

    def test_unauthorized_governor_cannot_sign_role(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(self.fx.key_a, Ed25519PrivateKey.generate()))

    def test_same_governor_twice_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(self.fx.key_a, self.fx.key_a))

    def test_missing_original_proof_key_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(proof_identity="f" * 64)

    def test_unsupported_source_role_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(role="witnesses")

    def test_mismatching_original_proof_key_denied(self):
        substituted = dict(self.checkpoint)
        keys = dict(substituted["checkpoint_custodians"])
        keys[self.key_id] = Ed25519PrivateKey.generate().public_key()
        substituted["checkpoint_custodians"] = keys
        with self.assertRaises(EvidenceRejected):
            self.sign(source=substituted)

    def test_bad_governor_signature_matching_digest_denied(self):
        altered = json.loads(self.raw)
        altered["signatures"][next(iter(altered["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(altered))

    def test_missing_second_role_signature_denied(self):
        altered = json.loads(self.raw)
        altered["signatures"].pop(next(iter(altered["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(altered))

    def test_changed_proof_key_id_denied(self):
        altered = json.loads(self.raw)
        altered["proof_key_id"] = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(altered))

    def test_changed_checkpoint_binding_denied(self):
        altered = json.loads(self.raw)
        altered["source_checkpoint_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(altered))

    def test_changed_role_field_denied(self):
        altered = json.loads(self.raw)
        altered["source_role"] = "receipt_custodians"
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(altered))

    def test_forged_source_graph_denied(self):
        forged = [{**self.checkpoint, "checkpoint": b"forged"}]
        with self.assertRaises(EvidenceRejected):
            self.verify(original_source_descriptors=forged)

    def test_missing_historical_source_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(original_source_descriptors=[])

    def test_rogue_nested_verification_sources_denied(self):
        wrong = self._v132_args()
        nested = dict(self.fx.inner_args)
        nested["original_source_descriptors"] = []
        wrong["inner_v131_verification_args"] = nested
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_verification_args=wrong)

    def test_noncanonical_role_certificate_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
