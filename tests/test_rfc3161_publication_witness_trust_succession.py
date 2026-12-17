"""PALACO v3.3 historic witnessed publication and governance succession tests."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "publication_succession_v33",
    ROOT / "tools/rfc3161_publication_witness_trust_succession.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "publication_v32_fixture",
    ROOT / "tests/test_rfc3161_revocation_publication_witnesses.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class HistoricalWitnessPublicationTrustTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.PublicationWitnessTests(
            "test_independent_signed_history_is_valid_but_remains_hold")
        self.f.setUp()
        self.reg = mod.registry
        self.gov_keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.governors = {"gov-one": public(self.gov_keys[0]),
                          "gov-two": public(self.gov_keys[1])}
        self.gov_orgs = {"gov-one": "agency-one", "gov-two": "agency-two"}
        old = {
            "schema_version": "2.1.0", "revision": 3,
            "previous_digest": "0" * 64, "members": {
                "archive-one": {"key_hex": self.f.keys["archive-one"],
                                "organization": "institution-one"},
                "archive-two": {"key_hex": self.f.keys["archive-two"],
                                "organization": "institution-two"}},
            "revoked_ids": []}
        self.old_raw = self.reg._canonical(old)
        self.old_pin = hashlib.sha256(self.reg.DOMAIN + self.old_raw).hexdigest()
        new = {
            "schema_version": "2.1.0", "revision": 4,
            "previous_digest": self.old_pin,
            "members": dict(old["members"]),
            "revoked_ids": ["archive-one"]}
        self.new_raw = self.reg._canonical(new)
        self.new_pin = hashlib.sha256(self.reg.DOMAIN + self.new_raw).hexdigest()
        self.governance = self.make_governance()
        self.binding = mod._binding(
            self.f.inputs["expected_publication_sha256"], self.old_pin, 3)
        self.binding_pin = hashlib.sha256(mod.DOMAIN + self.binding).hexdigest()
        self.bindings = self.make_bindings()

    def make_governance(self):
        stmt = self.reg._canonical({
            "schema_version": "2.1.0",
            "previous_digest": self.old_pin,
            "proposed_digest": self.new_pin,
            "previous_revision": 3,
            "proposed_revision": 4})
        return [
            {"governor_id": gid,
             "signature_hex": private.sign(self.reg.TRANSITION_DOMAIN + stmt).hex()}
            for gid, private in zip(("gov-one", "gov-two"), self.gov_keys)]

    def make_bindings(self):
        return [
            {"witness_id": wid,
             "signature_hex": private.sign(mod.DOMAIN + self.binding).hex()}
            for wid, private in zip(("archive-one", "archive-two"), self.f.private)]

    def check(self, **kw):
        args = {
            "publication_inputs": self.f.inputs,
            "historical_registry_raw": self.old_raw,
            "proposed_registry_raw": self.new_raw,
            "expected_historical_registry_sha256": self.old_pin,
            "expected_proposed_registry_sha256": self.new_pin,
            "governance_signatures": self.governance,
            "governance_keys": self.governors,
            "governance_organizations": self.gov_orgs,
            "revoked_governors": set(),
            "witness_registry_binding_signatures": self.bindings,
            "expected_witness_registry_binding_sha256": self.binding_pin
        }
        args.update(kw)
        return mod.verify_historical_publication_trust_succession(**args)

    def test_historical_approval_survives_later_revocation_but_stays_hold(self):
        outcome = self.check()
        self.assertTrue(outcome["publication_trust_succession_valid"], outcome["reason"])
        self.assertEqual(outcome["historical_registry_revision"], 3)
        self.assertEqual(outcome["proposed_registry_revision"], 4)
        self.assertFalse(outcome["historical_signing_time_proven"])
        self.assertFalse(outcome["rfc3161_validated"])
        self.assertFalse(outcome["authorization_granted"])
        self.assertEqual(outcome["release_gate"], "HOLD")

    def test_wrong_historical_or_new_registry_pin_denied(self):
        self.assertIn("independent-registry-pin-mismatch", self.check(
            expected_historical_registry_sha256="f" * 64)["reason"])
        self.assertIn("independent-registry-pin-mismatch", self.check(
            expected_proposed_registry_sha256="f" * 64)["reason"])

    def test_changed_historical_witness_org_or_key_denied(self):
        changed = dict(self.f.inputs)
        changed["witness_organizations"] = dict(changed["witness_organizations"])
        changed["witness_organizations"]["archive-two"] = "fraud"
        self.assertEqual(self.check(publication_inputs=changed)["reason"],
                         "historical-witness-trust-snapshot-mismatch")
        changed = dict(self.f.inputs)
        changed["trusted_witness_keys"] = dict(changed["trusted_witness_keys"])
        changed["trusted_witness_keys"]["archive-one"] = "0" * 64
        self.assertEqual(self.check(publication_inputs=changed)["reason"],
                         "historical-witness-trust-snapshot-mismatch")

    def test_wrong_publication_registry_binding_denied(self):
        self.assertEqual(self.check(
            expected_witness_registry_binding_sha256="f" * 64)["reason"],
            "independent-publication-registry-binding-pin-mismatch")

    def test_replayed_or_forged_binding_signature_denied(self):
        duplicated = [dict(self.bindings[0]), dict(self.bindings[0])]
        self.assertEqual(self.check(
            witness_registry_binding_signatures=duplicated)["reason"],
            "duplicate-or-historically-revoked-witness")
        forged = [dict(x) for x in self.bindings]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(
            witness_registry_binding_signatures=forged)["reason"],
            "invalid-historical-binding-signature")

    def test_later_revocation_must_not_be_retroactively_applied(self):
        changed = dict(self.f.inputs)
        changed["revoked_witnesses"] = {"archive-one"}
        self.assertEqual(self.check(publication_inputs=changed)["reason"],
                         "historical-witness-trust-snapshot-mismatch")

    def test_unauthorized_governor_and_org_duplication_denied(self):
        self.assertIn("duplicate-or-revoked-governor",
                      self.check(revoked_governors={"gov-one"})["reason"])
        self.assertIn("insufficient-independent-governance-organizations",
                      self.check(governance_organizations={
                          "gov-one": "same", "gov-two": "same"})["reason"])

    def test_revocation_rollback_or_member_rewrite_denied(self):
        changed = self.reg._decode(self.new_raw)
        changed["members"]["archive-one"]["key_hex"] = "f" * 64
        bad = self.reg._canonical(changed)
        self.assertEqual(self.check(proposed_registry_raw=bad,
                                    expected_proposed_registry_sha256=hashlib.sha256(
                                        self.reg.DOMAIN + bad).hexdigest())["reason"],
                         "witness-trust-transition-historical-witness-trust-rewritten")
        changed = self.reg._decode(self.new_raw)
        changed["revoked_ids"] = []
        bad = self.reg._canonical(changed)
        self.assertFalse(self.check(proposed_registry_raw=bad)["publication_trust_succession_valid"])

    def test_tampered_underlying_history_denied(self):
        altered = dict(self.f.inputs)
        altered["history_inputs"] = dict(altered["history_inputs"])
        altered["history_inputs"]["expected_terminal_checkpoint_sha256"] = "f" * 64
        self.assertIn("historical-checkpoint-", self.check(
            publication_inputs=altered)["reason"])


if __name__ == "__main__":
    unittest.main()
