"""PALACO v3.8 historical time-witness roster and equivocation regressions."""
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


mod = load("time_roster_v38", "tools/rfc3161_time_witness_roster_continuity.py")
fixture = load("time_witness_v37_fixture",
               "tests/test_rfc3161_independent_time_window_witnesses.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class TimeWitnessRosterContinuityTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentTsaTimeWindowWitnessTests(
            "test_quorum_for_authenticated_time_claim_keeps_hold")
        self.f.setUp()
        self.reg = mod.registry
        self.gov_keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.governors = {"gov-alpha": public(self.gov_keys[0]),
                          "gov-beta": public(self.gov_keys[1])}
        self.gov_orgs = {"gov-alpha": "council-alpha",
                         "gov-beta": "council-beta"}
        old = {
            "schema_version": "2.1.0", "revision": 8,
            "previous_digest": "0" * 64,
            "members": {
                "clock-a": {"key_hex": self.f.keys["clock-a"],
                            "organization": self.f.orgs["clock-a"]},
                "clock-b": {"key_hex": self.f.keys["clock-b"],
                            "organization": self.f.orgs["clock-b"]}},
            "revoked_ids": []}
        self.old_raw = self.reg._canonical(old)
        self.old_pin = hashlib.sha256(self.reg.DOMAIN + self.old_raw).hexdigest()
        new = {
            "schema_version": "2.1.0", "revision": 9,
            "previous_digest": self.old_pin, "members": dict(old["members"]),
            "revoked_ids": ["clock-a"]}
        self.new_raw = self.reg._canonical(new)
        self.new_pin = hashlib.sha256(self.reg.DOMAIN + self.new_raw).hexdigest()
        self.governance = self.make_governance()
        self.args = self.prepare(self.f.inputs)

    def make_governance(self):
        stmt = self.reg._canonical({
            "schema_version": "2.1.0", "previous_digest": self.old_pin,
            "proposed_digest": self.new_pin,
            "previous_revision": 8, "proposed_revision": 9})
        return [
            {"governor_id": wid,
             "signature_hex": private.sign(self.reg.TRANSITION_DOMAIN + stmt).hex()}
            for wid, private in zip(("gov-alpha", "gov-beta"), self.gov_keys)]

    def prepare(self, window_inputs):
        binding = mod._binding(
            window_inputs["expected_statement_sha256"], self.old_pin, 8)
        signatures = [
            {"witness_id": wid, "signature_hex": private.sign(mod.DOMAIN + binding).hex()}
            for wid, private in zip(("clock-a", "clock-b"), self.f.private)]
        return {
            "window_inputs": window_inputs,
            "historical_registry_raw": self.old_raw,
            "successor_registry_raw": self.new_raw,
            "expected_historical_registry_sha256": self.old_pin,
            "expected_successor_registry_sha256": self.new_pin,
            "governance_signatures": self.governance,
            "governance_keys": self.governors,
            "governance_organizations": self.gov_orgs,
            "revoked_governors": set(),
            "roster_binding_signatures": signatures,
            "expected_roster_binding_sha256": hashlib.sha256(
                mod.DOMAIN + binding).hexdigest()
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_time_witness_roster_continuity(**args)

    def test_historical_quorum_survives_later_revocation_without_authorization(self):
        result = self.check()
        self.assertTrue(result["time_witness_roster_valid"], result["reason"])
        self.assertEqual(result["historical_roster_revision"], 8)
        self.assertEqual(result["successor_roster_revision"], 9)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_wrong_historical_or_successor_pin_denied(self):
        for key in ("expected_historical_registry_sha256",
                    "expected_successor_registry_sha256"):
            self.assertIn("independent-registry-pin-mismatch",
                          self.check(**{key: "f" * 64})["reason"])

    def test_historical_key_or_org_substitution_denied(self):
        changed = dict(self.f.inputs)
        changed["trusted_witness_keys"] = dict(self.f.keys)
        changed["trusted_witness_keys"]["clock-a"] = "f" * 64
        self.assertEqual(self.check(window_inputs=changed)["reason"],
                         "historical-time-witness-roster-substitution")
        changed = dict(self.f.inputs)
        changed["witness_organizations"] = dict(self.f.orgs)
        changed["witness_organizations"]["clock-b"] = "different-org"
        self.assertEqual(self.check(window_inputs=changed)["reason"],
                         "historical-time-witness-roster-substitution")

    def test_later_revocation_not_applied_to_historical_snapshot(self):
        changed = dict(self.f.inputs)
        changed["revoked_witnesses"] = {"clock-a"}
        self.assertEqual(self.check(window_inputs=changed)["reason"],
                         "historical-time-witness-roster-substitution")

    def test_wrong_binding_pin_and_forged_signature_denied(self):
        self.assertEqual(self.check(
            expected_roster_binding_sha256="f" * 64)["reason"],
            "independent-time-roster-binding-pin-mismatch")
        changed = [dict(x) for x in self.args["roster_binding_signatures"]]
        changed[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(roster_binding_signatures=changed)["reason"],
                         "invalid-time-roster-binding-signature")

    def test_duplicate_witness_or_revoked_governor_denied(self):
        repeated = [dict(self.args["roster_binding_signatures"][0])] * 2
        self.assertEqual(self.check(roster_binding_signatures=repeated)["reason"],
                         "duplicate-or-historically-revoked-time-witness")
        self.assertIn("duplicate-or-revoked-governor",
                      self.check(revoked_governors={"gov-alpha"})["reason"])

    def test_tampered_register_or_window_denied(self):
        new = self.reg._decode(self.new_raw)
        new["members"]["clock-a"]["key_hex"] = "f" * 64
        altered = self.reg._canonical(new)
        self.assertIn("historical-witness-trust-rewritten", self.check(
            successor_registry_raw=altered,
            expected_successor_registry_sha256=hashlib.sha256(
                self.reg.DOMAIN + altered).hexdigest())["reason"])
        changed = dict(self.f.inputs)
        changed["expected_statement_sha256"] = "f" * 64
        self.assertIn("time-window-", self.check(window_inputs=changed)["reason"])

    def test_two_different_historically_witnessed_anchors_quarantined(self):
        other = dict(self.f.f.inputs)
        other["trusted_window_end_unix"] -= 60
        other["independent_time_anchor_sha256"] = self.f.f.anchor(other)
        second = self.f.prepare(other)
        right = self.prepare(second)
        outcome = mod.inspect_historical_time_roster_equivocation(self.args, right)
        self.assertTrue(outcome["time_anchor_roster_conflict"], outcome["reason"])
        self.assertFalse(outcome["authorization_granted"])
        self.assertEqual(outcome["state"], "quarantined")

    def test_same_anchor_no_fork_and_malformed_inputs_denied(self):
        self.assertEqual(mod.inspect_historical_time_roster_equivocation(
            self.args, self.args)["reason"], "same-time-window-anchor-no-fork")
        self.assertEqual(mod.inspect_historical_time_roster_equivocation(
            {}, self.args)["reason"], "invalid-competing-historical-time-rosters")
        self.assertEqual(self.check(roster_binding_signatures=[])["reason"],
                         "invalid-historical-time-roster-policy")


if __name__ == "__main__":
    unittest.main()
