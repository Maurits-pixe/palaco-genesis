"""PALACO v2.2 historical fork-witness trust regressions."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "historical_fork_tested", ROOT / "tools/historical_fork_witness_trust.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "witness_fork_fixture", ROOT / "tests/test_review_session_fork_witnesses.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


class HistoricalWitnessTrustTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentForkWitnessTests("test_two_independent_witnesses_verify_but_never_authorize")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.gov = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.gkeys = {
            k: p.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw).hex()
            for k, p in zip(("governor-one", "governor-two"), self.gov)}
        self.gorgs = {"governor-one": "agency-one",
                      "governor-two": "agency-two"}
        self.old = {"schema_version": "2.1.0", "revision": 7,
                    "previous_digest": "0" * 64,
                    "members": {
                        "alice": {"key_hex": self.f.public["alice"],
                                  "organization": "org-one"},
                        "bob": {"key_hex": self.f.public["bob"],
                                "organization": "org-two"}},
                    "revoked_ids": []}
        self.new = json.loads(json.dumps(self.old))
        self.new["revision"] = 8
        self.new["revoked_ids"] = ["alice"]
        self.prepare()

    def prepare(self):
        self.old_raw = mod.registry._canonical(self.old)
        self.old_pin = hashlib.sha256(mod.registry.DOMAIN + self.old_raw).hexdigest()
        self.new["previous_digest"] = self.old_pin
        self.new_raw = mod.registry._canonical(self.new)
        self.new_pin = hashlib.sha256(mod.registry.DOMAIN + self.new_raw).hexdigest()
        statement = mod.registry._canonical({
            "schema_version": "2.1.0",
            "previous_digest": self.old_pin,
            "proposed_digest": self.new_pin,
            "previous_revision": self.old["revision"],
            "proposed_revision": self.new["revision"]})
        message = mod.registry.TRANSITION_DOMAIN + statement
        self.gov_sigs = [
            {"governor_id": name, "signature_hex": private.sign(message).hex()}
            for name, private in zip(("governor-one", "governor-two"), self.gov)]
        statement = mod.witness._payload(
            *self.f.op, *self.f.ap, self.f.ah, *self.f.bp, self.f.bh)
        fork_sha = hashlib.sha256(
            mod.witness.DOMAIN + mod.witness._canonical(statement)).hexdigest()
        self.binding = mod.registry._canonical(
            mod._binding(self.old_pin, self.old["revision"], fork_sha))
        self.binding_pin = hashlib.sha256(
            mod.BINDING_DOMAIN + self.binding).hexdigest()

    def check(self, **overrides):
        f = self.f
        values = {
            "previous_registry_raw": self.old_raw,
            "current_registry_raw": self.new_raw,
            "expected_previous_registry_sha256": self.old_pin,
            "expected_current_registry_sha256": self.new_pin,
            "governance_signatures": self.gov_sigs,
            "governance_keys": self.gkeys,
            "governance_organizations": self.gorgs,
            "revoked_governors": set(),
            "raw_historical_binding": self.binding,
            "expected_historical_binding_sha256": self.binding_pin,
            "predecessor_db": f.old, "predecessor_head": f.op[0],
            "predecessor_count": f.op[1],
            "candidate_a_db": f.a, "candidate_a_head": f.ap[0],
            "candidate_a_count": f.ap[1],
            "candidate_a_evidence": f.ae, "candidate_a_evidence_pin": f.ah,
            "candidate_b_db": f.b, "candidate_b_head": f.bp[0],
            "candidate_b_count": f.bp[1],
            "candidate_b_evidence": f.be, "candidate_b_evidence_pin": f.bh,
            "witness_signatures": f.signatures}
        values.update(overrides)
        return mod.verify_historical_fork_witness_trust(**values)

    def test_historical_witness_valid_even_when_later_revoked(self):
        result = self.check()
        self.assertTrue(result["historical_witness_valid"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")
        self.assertEqual(result["historical_registry_revision"], 7)

    def test_historically_revoked_witness_denied(self):
        self.old["revoked_ids"] = ["alice"]
        self.new["revoked_ids"] = ["alice"]
        self.new["members"]["charlie"] = {"key_hex": "c" * 64, "organization": "org-three"}
        self.prepare()
        result = self.check()
        self.assertEqual(result["reason"], "historical-witness-replayed-or-revoked-fork-witness")

    def test_wrong_binding_digest_or_missing_pin_denied(self):
        self.assertEqual(self.check(
            expected_historical_binding_sha256="f" * 64)["reason"],
            "historical-binding-independent-pin-mismatch")
        self.assertEqual(self.check(
            expected_historical_binding_sha256="")["reason"],
            "missing-independent-historical-binding-pin")

    def test_fork_statement_substitution_denied(self):
        self.assertEqual(self.check(candidate_b_head="f" * 64)["reason"],
                         "historical-fork-registry-binding-mismatch")

    def test_roll_back_registry_revision_or_unrevoke_denied(self):
        self.new["revision"] = self.old["revision"]
        self.prepare()
        self.assertEqual(self.check()["reason"], "registry-registry-revision-or-link-rollback")
        self.new["revision"] = self.old["revision"] + 1
        self.old["revoked_ids"] = ["bob"]
        self.new["revoked_ids"] = []
        self.prepare()
        self.assertEqual(self.check()["reason"], "registry-historical-witness-revocation-reversed")

    def test_malformed_binding_denied(self):
        self.assertEqual(self.check(raw_historical_binding=b"x" * 4097)["reason"],
                         "invalid-historical-binding-byte-budget")
        self.assertEqual(self.check(raw_historical_binding=self.binding + b" ")["reason"],
                         "noncanonical-historical-binding")


if __name__ == "__main__":
    unittest.main()
