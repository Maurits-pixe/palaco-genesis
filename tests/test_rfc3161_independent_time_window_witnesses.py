"""PALACO v3.7 independently signed TSA policy-window quorum regressions."""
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


mod = load("independent_time_witnesses_v37",
           "tools/rfc3161_independent_time_window_witnesses.py")
fixture = load("tsa_time_policy_fixture_v36",
               "tests/test_rfc3161_tsa_time_policy_review.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentTsaTimeWindowWitnessTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.TsaTimePolicyReviewTests(
            "test_correct_pinned_time_policy_without_time_authorization")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"clock-a": public(self.private[0]),
                     "clock-b": public(self.private[1])}
        self.orgs = {"clock-a": "observatory-a", "clock-b": "observatory-b"}
        self.inputs = self.prepare(dict(self.f.inputs))

    def prepare(self, policy_inputs):
        reviewed = mod.policy.verify_independent_tsa_time_policy(**policy_inputs)
        self.assertTrue(reviewed["tsa_time_policy_review_valid"], reviewed["reason"])
        statement = mod.registry._canonical(mod._statement(policy_inputs, reviewed))
        signatures = [
            {"witness_id": wid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for wid, private in zip(("clock-a", "clock-b"), self.private)]
        return {
            "policy_inputs": policy_inputs,
            "raw_window_statement": statement,
            "expected_statement_sha256": hashlib.sha256(mod.DOMAIN + statement).hexdigest(),
            "witness_signatures": signatures,
            "trusted_witness_keys": dict(self.keys),
            "witness_organizations": dict(self.orgs),
            "revoked_witnesses": set()
        }

    def check(self, **kw):
        args = dict(self.inputs)
        args.update(kw)
        return mod.verify_independent_time_window_witness_quorum(**args)

    def test_quorum_for_authenticated_time_claim_keeps_hold(self):
        r = self.check()
        self.assertTrue(r["independent_time_witness_quorum_valid"], r["reason"])
        self.assertEqual(r["witness_organization_count"], 2)
        self.assertFalse(r["rfc3161_validated"])
        self.assertFalse(r["historical_signing_time_proven"])
        self.assertFalse(r["authorization_granted"])
        self.assertEqual(r["release_gate"], "HOLD")

    def test_independent_statement_pin_missing_or_wrong_denied(self):
        self.assertEqual(self.check(expected_statement_sha256="bad")["reason"],
                         "invalid-independent-window-witness-policy")
        self.assertEqual(self.check(expected_statement_sha256="f" * 64)["reason"],
                         "independent-window-statement-pin-mismatch")

    def test_untrusted_or_revoked_witness_denied(self):
        self.assertEqual(self.check(revoked_witnesses={"clock-a"})["reason"],
                         "duplicate-or-revoked-time-witness")
        changed = dict(self.keys)
        del changed["clock-b"]
        self.assertEqual(self.check(trusted_witness_keys=changed)["reason"],
                         "missing-authenticated-time-witness")

    def test_repeated_id_or_key_denied(self):
        repeated = [dict(self.inputs["witness_signatures"][0])] * 2
        self.assertEqual(self.check(witness_signatures=repeated)["reason"],
                         "duplicate-or-revoked-time-witness")
        changed = dict(self.keys)
        changed["clock-b"] = changed["clock-a"]
        self.assertEqual(self.check(trusted_witness_keys=changed)["reason"],
                         "reused-time-witness-signing-key")

    def test_same_organization_collusion_denied(self):
        self.assertEqual(self.check(witness_organizations={
            "clock-a": "same", "clock-b": "same"})["reason"],
            "insufficient-independent-time-witness-organizations")

    def test_forged_signature_and_noncanonical_statement_denied(self):
        changed = [dict(item) for item in self.inputs["witness_signatures"]]
        changed[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(witness_signatures=changed)["reason"],
                         "invalid-time-witness-signature")
        self.assertEqual(self.check(
            raw_window_statement=self.inputs["raw_window_statement"] + b" ")["reason"],
            "noncanonical-window-witness-statement")

    def test_modified_historical_registry_or_ocsp_denied(self):
        bad = dict(self.f.inputs)
        bad["expected_ocsp_sha256"] = "f" * 64
        self.assertIn("tsa-time-policy-", self.check(policy_inputs=bad)["reason"])

    def test_equal_anchors_not_a_split(self):
        out = mod.inspect_time_window_split_view(self.inputs, self.inputs)
        self.assertFalse(out["time_window_split_view_detected"])
        self.assertEqual(out["reason"], "no-competing-time-window-anchors")

    def test_two_signed_distinct_window_anchors_quarantined(self):
        other = dict(self.f.inputs)
        other["trusted_window_end_unix"] = other["trusted_window_end_unix"] - 60
        other["independent_time_anchor_sha256"] = self.f.anchor(other)
        right = self.prepare(other)
        out = mod.inspect_time_window_split_view(self.inputs, right)
        self.assertTrue(out["time_window_split_view_detected"], out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["state"], "quarantined")


if __name__ == "__main__":
    unittest.main()
