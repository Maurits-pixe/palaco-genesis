"""PALACO v2.1: independent witness registry continuity regressions."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MODULE = Path(__file__).resolve().parents[1] / "tools/witness_trust_registry_continuity.py"
spec = importlib.util.spec_from_file_location("witness_trust_continuity_v21", MODULE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class WitnessTrustRegistryContinuityTests(unittest.TestCase):
    def setUp(self):
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {
            label: key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw).hex()
            for label, key in zip(("gov-a", "gov-b"), self.private)}
        self.orgs = {"gov-a": "org-one", "gov-b": "org-two"}
        self.old = {"schema_version": "2.1.0", "revision": 4,
                    "previous_digest": "0" * 64,
                    "members": {
                        "w-a": {"key_hex": "a" * 64, "organization": "org-one"},
                        "w-b": {"key_hex": "b" * 64, "organization": "org-two"}},
                    "revoked_ids": []}
        self.new = json.loads(json.dumps(self.old))
        self.new["revision"] = 5
        self.new["revoked_ids"] = ["w-a"]
        self.prepare()

    def prepare(self):
        self.old_raw = mod._canonical(self.old)
        self.old_pin = hashlib.sha256(mod.DOMAIN + self.old_raw).hexdigest()
        self.new["previous_digest"] = self.old_pin
        self.new_raw = mod._canonical(self.new)
        self.new_pin = hashlib.sha256(mod.DOMAIN + self.new_raw).hexdigest()
        statement = mod._canonical({
            "schema_version": "2.1.0", "previous_digest": self.old_pin,
            "proposed_digest": self.new_pin, "previous_revision": self.old["revision"],
            "proposed_revision": self.new["revision"]})
        message = mod.TRANSITION_DOMAIN + statement
        self.signatures = [
            {"governor_id": name, "signature_hex": private.sign(message).hex()}
            for name, private in zip(("gov-a", "gov-b"), self.private)]

    def check(self, **overrides):
        args = {
            "previous_raw": self.old_raw, "proposed_raw": self.new_raw,
            "expected_previous_sha256": self.old_pin,
            "expected_proposed_sha256": self.new_pin,
            "governance_signatures": self.signatures,
            "governance_keys": self.keys,
            "governance_organizations": self.orgs,
            "revoked_governors": set()}
        args.update(overrides)
        return mod.verify_witness_trust_registry_transition(**args)

    def test_signed_revocation_advances_without_authorization(self):
        out = self.check()
        self.assertTrue(out["registry_transition_valid"])
        self.assertEqual(out["release_gate"], "HOLD")
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["governor_organization_count"], 2)

    def test_rollback_of_revocation_denied_even_with_valid_signatures(self):
        self.old["revoked_ids"] = ["w-a"]
        self.new["revoked_ids"] = []
        self.prepare()
        self.assertEqual(self.check()["reason"],
                         "historical-witness-revocation-reversed")

    def test_historical_key_or_organization_rewriting_denied(self):
        self.new["members"]["w-a"]["organization"] = "org-three"
        self.prepare()
        self.assertEqual(self.check()["reason"], "historical-witness-trust-rewritten")
        self.new["members"]["w-a"]["organization"] = "org-one"
        self.new["members"]["w-a"]["key_hex"] = "c" * 64
        self.prepare()
        self.assertEqual(self.check()["reason"], "historical-witness-trust-rewritten")

    def test_invalid_prior_pin_or_revision_link_denied(self):
        self.assertEqual(self.check(expected_previous_sha256="f" * 64)["reason"],
                         "independent-registry-pin-mismatch")
        self.new["revision"] = 7
        self.prepare()
        self.assertEqual(self.check()["reason"], "registry-revision-or-link-rollback")

    def test_canonical_json_duplicate_fields_and_budget_denied(self):
        self.assertEqual(self.check(proposed_raw=b"x" * (mod.MAX_RAW + 1))["reason"],
                         "invalid-registry-byte-budget")
        self.assertEqual(self.check(proposed_raw=self.new_raw[:-1] + b', "revision":5}')["reason"],
                         "noncanonical-registry-json")
        self.assertEqual(self.check(proposed_raw=b"invalid")["reason"],
                         "invalid-registry-json")

    def test_same_organization_and_same_signing_key_denied(self):
        out = self.check(governance_organizations={
            "gov-a": "org-one", "gov-b": "org-one"})
        self.assertEqual(out["reason"], "insufficient-independent-governance-organizations")
        second = [dict(x) for x in self.signatures]
        second[1]["signature_hex"] = second[0]["signature_hex"]
        self.assertEqual(self.check(
            governance_signatures=second,
            governance_keys={"gov-a": self.keys["gov-a"], "gov-b": self.keys["gov-a"]}
        )["reason"], "duplicate-governance-signing-key")

    def test_revoked_duplicate_or_invalid_signature_denied(self):
        self.assertEqual(self.check(revoked_governors={"gov-a"})["reason"],
                         "duplicate-or-revoked-governor")
        self.assertEqual(self.check(governance_signatures=[
            self.signatures[0], self.signatures[0]])["reason"],
            "duplicate-or-revoked-governor")
        forged = [dict(x) for x in self.signatures]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(governance_signatures=forged)["reason"],
                         "invalid-governance-signature")

    def test_noop_transition_denied(self):
        self.new["revoked_ids"] = []
        self.prepare()
        self.assertEqual(self.check()["reason"], "unchanged-witness-trust-revision")


if __name__ == "__main__":
    unittest.main()
