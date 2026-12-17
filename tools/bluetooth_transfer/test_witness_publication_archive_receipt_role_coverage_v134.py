"""v13.4 full historical role roster coverage and omission regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_governance_role_binding_v133 import (
    HistoricalProofRoleBindingTests,
)
from witness_publication_archive_receipt_governance_role_binding_v133 import (
    sign_role_binding,
)
from witness_publication_archive_receipt_role_coverage_v134 import (
    required_roles, create_coverage, verify_coverage,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest


class CompleteHistoricalRoleRosterTests(unittest.TestCase):
    def setUp(self):
        fx = HistoricalProofRoleBindingTests(
            methodName="test_role_bound_to_real_historic_checkpoint_signer")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.source = fx.checkpoint
        self.certificates = {}
        for role in required_roles(self.source, 0):
            key = f"{role['role']}:{role['key_id']}"
            self.certificates[key] = sign_role_binding(
                digest(fx.fx.raw), fx.root, fx.fx.head,
                self.source, 0, role["role"], role["key_id"],
                fx.fx.genesis, fx.governors)
        self.pins = {name: digest(raw) for name, raw in self.certificates.items()}
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "v132_digest": digest(self.fx.fx.raw),
            "source": self.source,
            "index": 0,
            "certificates": self.certificates,
            "governors": self.fx.governors,
        }
        args.update(changes)
        return create_coverage(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = {
            "independent_coverage_digest": digest(signed),
            "v132_zip": self.fx.fx.raw,
            "v132_verification_args": self.fx._v132_args(),
            "original_source_descriptors": self.fx.sources,
            "trusted_genesis": self.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.root,
            "pinned_transition_head": self.fx.fx.head,
            "pinned_transition_count": 1,
            "certificates": self.certificates,
            "independent_certificate_pins": self.pins,
        }
        args.update(changes)
        return verify_coverage(signed, **args)

    def test_complete_roster_verification_hold(self):
        result = self.verify()
        self.assertEqual(result["roles"], len(self.certificates))
        self.assertEqual(result["authorization"], "DENY")
        self.assertGreaterEqual(result["roles"], 4)

    def test_two_distinct_explicit_roles(self):
        names = {item["role"] for item in required_roles(self.source, 0)}
        self.assertEqual(names, {"checkpoint_custodians", "receipt_custodians"})

    def test_missing_one_role_certificate_denied(self):
        changed = dict(self.certificates)
        changed.pop(next(iter(changed)))
        with self.assertRaises(EvidenceRejected):
            self.sign(certificates=changed)

    def test_extra_unknown_role_certificate_denied(self):
        changed = {**self.certificates, "unknown:f": b"forged"}
        with self.assertRaises(EvidenceRejected):
            self.sign(certificates=changed)

    def test_wrong_per_certificate_pin_denied(self):
        changed = dict(self.pins)
        changed[next(iter(changed))] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_certificate_pins=changed)

    def test_missing_certificate_pin_denied(self):
        changed = dict(self.pins)
        changed.pop(next(iter(changed)))
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_certificate_pins=changed)

    def test_stale_independent_coverage_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_coverage_digest=ZERO)

    def test_changed_historical_source_denied(self):
        changed = {**self.source, "checkpoint": b"forged"}
        with self.assertRaises(EvidenceRejected):
            self.sign(source=changed)

    def test_unapproved_roster_key_denied(self):
        changed_source = dict(self.source)
        role = "checkpoint_custodians"
        roster = dict(changed_source[role])
        identity = next(iter(roster))
        roster[identity] = Ed25519PrivateKey.generate().public_key()
        changed_source[role] = roster
        with self.assertRaises(EvidenceRejected):
            required_roles(changed_source, 0)

    def test_wrong_governance_signer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(self.fx.fx.key_a, self.fx.fx.key_a))

    def test_forged_manifest_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_missing_governor_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_future_epoch_denied(self):
        altered = dict(self.fx._v132_args())
        altered["checkpoint_sequence"] = 2
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_verification_args=altered)

    def test_wrong_genesis_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pinned_genesis_digest=ZERO)

    def test_changed_certificate_source_role_denied(self):
        changed = dict(self.certificates)
        identity = next(iter(changed))
        doc = json.loads(changed[identity])
        doc["source_role"] = "unknown"
        changed[identity] = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(certificates=changed)

    def test_duplicate_roster_key_cannot_replace_second_role(self):
        changed = dict(self.certificates)
        names = sorted(changed)
        changed[names[1]] = changed[names[0]]
        with self.assertRaises(EvidenceRejected):
            self.verify(certificates=changed)

    def test_noncanonical_coverage_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
