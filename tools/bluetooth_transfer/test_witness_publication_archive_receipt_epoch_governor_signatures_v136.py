"""v13.6 real v12.4 governor signature participation regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_actual_signatures_v135 import (
    ActualHistoricalParticipationTests,
)
from witness_publication_archive_receipt_epoch_governor_signatures_v136 import (
    _actual_transitions, create_attestation, verify_attestation,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class ActualEpochGovernorSignatureTests(unittest.TestCase):
    def setUp(self):
        fx = ActualHistoricalParticipationTests(
            methodName="test_real_checkpoint_and_receipt_signatures")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.source = fx.fx.source
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "source": self.source, "index": 0,
            "v132_digest": digest(self.fx.fx.fx.fx.raw),
            "participation_digest": digest(self.fx.raw),
            "governors": self.fx.fx.fx.governors,
        }
        args.update(changes)
        return create_attestation(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        prior_args = {
            "coverage": self.fx.fx.raw,
            "independent_coverage_digest": digest(self.fx.fx.raw),
            "v132_verification_args": self.fx.fx.fx._v132_args(),
            "trusted_genesis": self.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.fx.fx.root,
            "pinned_transition_head": self.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
            "certificates": self.fx.fx.certificates,
            "independent_certificate_pins": self.fx.fx.pins,
        }
        args = {
            "independent_attestation_digest": digest(signed),
            "participation": self.fx.raw,
            "independent_participation_digest": digest(self.fx.raw),
            "participation_verification_args": prior_args,
            "v132_zip": self.fx.fx.fx.fx.raw,
            "v132_verification_args": self.fx.fx.fx._v132_args(),
            "original_source_descriptors": self.fx.fx.fx.sources,
            "trusted_genesis": self.fx.fx.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.fx.fx.root,
            "pinned_transition_head": self.fx.fx.fx.fx.head,
            "pinned_transition_count": 1,
        }
        args.update(changes)
        return verify_attestation(signed, **args)

    def test_both_claims_both_actual_governors(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_ACTUAL_EPOCH_GOVERNOR_SIGNATURES")
        self.assertEqual(result["governor_signatures"], 4)
        self.assertEqual(result["authorization"], "DENY")

    def test_precisely_two_separate_roles_each_claim(self):
        entries = _actual_transitions(self.source, 0)
        self.assertEqual(len(entries), 4)
        for claim in ("a", "b"):
            roles = {e["role"] for e in entries if e["claim"] == claim}
            self.assertEqual(roles, {"old_governor", "new_governor"})

    def test_signature_digest_is_nonzero(self):
        self.assertTrue(all(entry["signature_digest"] != ZERO
                            for entry in _actual_transitions(self.source, 0)))

    def test_duplicate_governance_attestor_denied(self):
        key = self.fx.fx.fx.governors[0]
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(key, key))

    def test_old_governor_key_substitution_denied(self):
        source = dict(self.source)
        conflict = dict(source["conflicts"][0])
        claim = dict(conflict["source_a"])
        claim["old_governor"] = Ed25519PrivateKey.generate().public_key()
        conflict["source_a"] = claim
        source["conflicts"] = [conflict]
        with self.assertRaises(EvidenceRejected):
            self.sign(source=source)

    def test_new_governor_key_substitution_denied(self):
        source = dict(self.source)
        conflict = dict(source["conflicts"][0])
        claim = dict(conflict["source_b"])
        claim["new_governor"] = Ed25519PrivateKey.generate().public_key()
        conflict["source_b"] = claim
        source["conflicts"] = [conflict]
        with self.assertRaises(EvidenceRejected):
            self.sign(source=source)

    def test_missing_signed_conflict_claim_denied(self):
        source = {**self.source, "conflicts": []}
        with self.assertRaises(EvidenceRejected):
            self.sign(source=source)

    def test_identical_claims_denied(self):
        source = dict(self.source)
        conflict = dict(source["conflicts"][0])
        conflict["claim_b"] = conflict["claim_a"]
        source["conflicts"] = [conflict]
        with self.assertRaises(EvidenceRejected):
            self.sign(source=source)

    def test_changed_original_signature_denied(self):
        source = dict(self.source)
        conflict = dict(source["conflicts"][0])
        claim = json.loads(conflict["claim_a"])
        claim["old_signature"] = "AA=="
        changed = serialize(claim)
        conflict["claim_a"] = changed
        conflict["source_a"] = {**conflict["source_a"], "checkpoint": changed}
        source["conflicts"] = [conflict]
        with self.assertRaises(EvidenceRejected):
            self.sign(source=source)

    def test_missing_actual_signature_inventory_entry_denied(self):
        document = json.loads(self.raw)
        document["transitions"].pop()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_replaced_historical_signature_digest_denied(self):
        document = json.loads(self.raw)
        document["transitions"][0]["signature_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_bad_governance_attestation_signature_denied(self):
        document = json.loads(self.raw)
        document["signatures"][next(iter(document["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_removed_governance_attestation_signature_denied(self):
        document = json.loads(self.raw)
        document["signatures"].pop(next(iter(document["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_missing_independent_attestation_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_attestation_digest=ZERO)

    def test_wrong_participation_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_participation_digest=ZERO)

    def test_wrong_governance_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pinned_transition_head=ZERO)

    def test_wrong_historical_source_graph_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(original_source_descriptors=[])

    def test_noncanonical_attestation_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
