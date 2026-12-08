"""PALACO v4.6 anti-rollback remote archive trust succession tests."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("archive_egress_succession_v46",
           "tools/rfc3161_remote_archive_trust_succession.py")
fixture = load("egress_v45_fixture",
               "tests/test_rfc3161_remote_archive_egress_assurance.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class RemoteArchiveTrustSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentArchiveEgressAssuranceTests(
            "test_signed_governed_roster_and_two_pinned_archives_hold")
        self.f.setUp()
        self.previous = "c" * 64
        self.new_archive_private = Ed25519PrivateKey.generate()
        self.latest_policy = self.f.make_policy()
        self.latest_policy["archive_ip_allowlists"]["remote-a"] = ["9.9.9.9"]
        self.latest_policy["archive_tls_spki_sha256"]["remote-a"] = "d" * 64
        self.latest_policy["archive_signing_keys"]["remote-a"] = public(self.new_archive_private)
        self.args = self.prepare(self.latest_policy)

    def prepare(self, new_policy, old_policy=None, revision=17, previous=None):
        previous = self.previous if previous is None else previous
        old_trust = (self.f.trust if old_policy is None
                     else self.f.make_trust(old_policy))
        new_trust = self.f.make_trust(new_policy)
        stmt = mod.registry._canonical(mod._statement(
            old_trust["expected_trust_policy_sha256"],
            new_trust["expected_trust_policy_sha256"], revision, previous))
        signatures = [
            {"governor_id": gid,
             "signature_hex": private.sign(mod.DOMAIN + stmt).hex()}
            for gid, private in zip(
                ("network-governor-a", "network-governor-b"), self.f.private)]
        rotation_proofs = []
        previous_policy = self.f.policy if old_policy is None else old_policy
        for aid, key in previous_policy["archive_signing_keys"].items():
            if key != new_policy["archive_signing_keys"][aid]:
                # Fixture rotates the archive-a key. No live archive key enrolled.
                self.assertEqual(aid, "remote-a")
                message = mod.ROTATION_DOMAIN + stmt + aid.encode("ascii")
                rotation_proofs.append({
                    "archive_id": aid,
                    "old_signature_hex": self.f.f.private[0].sign(message).hex(),
                    "new_signature_hex": self.new_archive_private.sign(message).hex()})
        return {
            "historical_trust_inputs": old_trust,
            "proposed_trust_inputs": new_trust,
            "raw_transition": stmt,
            "expected_transition_sha256": hashlib.sha256(mod.DOMAIN + stmt).hexdigest(),
            "previous_transition_sha256": previous,
            "historical_revision": revision,
            "expected_latest_revision": revision + 1,
            "expected_latest_policy_sha256": new_trust["expected_trust_policy_sha256"],
            "transition_signatures": signatures,
            "archive_rotation_proofs": rotation_proofs
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_archive_egress_trust_succession(**args)

    def test_signed_archive_key_spki_and_ip_rotation_stays_hold(self):
        result = self.check()
        self.assertTrue(result["archive_egress_succession_valid"], result["reason"])
        self.assertEqual(result["archive_key_rotations"], 1)
        self.assertEqual(result["historical_policy_revision"], 17)
        self.assertEqual(result["proposed_policy_revision"], 18)
        self.assertFalse(result["authorization_granted"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_independent_head_pin_and_previous_transition_rollback_denied(self):
        self.assertEqual(self.check(expected_latest_policy_sha256="f" * 64)["reason"],
                         "independently-pinned-latest-egress-policy-mismatch")
        self.assertEqual(self.check(previous_transition_sha256="f" * 64)["reason"],
                         "egress-transition-revision-or-policy-binding-mismatch")

    def test_missing_revision_reordered_transition_and_noop_denied(self):
        self.assertEqual(self.check(expected_latest_revision=19)["reason"],
                         "invalid-archive-succession-policy")
        self.assertEqual(self.check(historical_revision=18)["reason"],
                         "egress-transition-revision-or-policy-binding-mismatch")
        identical = self.prepare(self.f.policy)
        self.assertEqual(mod.verify_archive_egress_trust_succession(**identical)["reason"],
                         "no-op-archive-trust-transition")

    def test_archive_revocation_rollback_denied(self):
        old = self.f.make_policy()
        old["revoked_archives"] = ["remote-a"]
        proposed = self.f.make_policy()
        proposed["archive_ip_allowlists"]["remote-b"] = ["9.9.9.9"]
        altered = self.prepare(proposed, old_policy=old)
        self.assertEqual(mod.verify_archive_egress_trust_succession(**altered)["reason"],
                         "archive-revocation-rollback")

    def test_endpoint_or_organization_reassignment_denied(self):
        proposed = self.f.make_policy()
        proposed["archive_endpoints"]["remote-a"] = (
            "https://new-archive-a.example.org/v4.4/receipt.json")
        altered = self.prepare(proposed)
        self.assertEqual(mod.verify_archive_egress_trust_succession(**altered)["reason"],
                         "unapproved-archive-identity-or-endpoint-reassignment")
        proposed = self.f.make_policy()
        proposed["archive_organizations"]["remote-a"] = "unapproved-new-organization"
        altered = self.prepare(proposed)
        self.assertEqual(mod.verify_archive_egress_trust_succession(**altered)["reason"],
                         "unapproved-archive-identity-or-endpoint-reassignment")

    def test_missing_dual_rotation_proof_or_forged_new_key_denied(self):
        self.assertEqual(self.check(archive_rotation_proofs=[])["reason"],
                         "missing-or-surplus-archive-key-rotation-proof")
        proof = [dict(x) for x in self.args["archive_rotation_proofs"]]
        proof[0]["new_signature_hex"] = "0" * 128
        self.assertEqual(self.check(archive_rotation_proofs=proof)["reason"],
                         "invalid-dual-archive-key-rotation-signature")

    def test_forged_or_duplicate_governor_and_transition_pin_denied(self):
        proofs = [dict(x) for x in self.args["transition_signatures"]]
        proofs[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(transition_signatures=proofs)["reason"],
                         "invalid-egress-transition-governor-signature")
        self.assertEqual(self.check(transition_signatures=[proofs[1]] * 2)["reason"],
                         "duplicate-or-revoked-transition-governor")
        self.assertEqual(self.check(expected_transition_sha256="f" * 64)["reason"],
                         "independent-egress-transition-pin-mismatch")

    def test_two_independently_signed_competing_heads_quarantined(self):
        another = self.f.make_policy()
        another["archive_ip_allowlists"]["remote-b"] = ["9.9.9.9"]
        right = self.prepare(another)
        result = mod.inspect_archive_egress_roster_fork(self.args, right)
        self.assertTrue(result["archive_egress_roster_fork_detected"], result["reason"])
        self.assertEqual(result["state"], "quarantined")
        self.assertFalse(result["authorization_granted"])

    def test_same_successor_and_invalid_competition_not_forks(self):
        self.assertEqual(mod.inspect_archive_egress_roster_fork(
            self.args, self.args)["reason"], "same-successor-policy-no-fork")
        self.assertEqual(mod.inspect_archive_egress_roster_fork(
            {}, self.args)["reason"], "invalid-competing-egress-succession-evidence")
        self.assertEqual(self.check(
            raw_transition=self.args["raw_transition"] + b" ")["reason"],
            "noncanonical-egress-transition")


if __name__ == "__main__":
    unittest.main()
