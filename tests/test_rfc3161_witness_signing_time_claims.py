"""PALACO v3.4 independent witness signature-set observation receipt regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "signing_time_claims_v34", ROOT / "tools/rfc3161_witness_signing_time_claims.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "publication_succession_fixture_v33",
    ROOT / "tests/test_rfc3161_publication_witness_trust_succession.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentSigningTimeClaimsTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalWitnessPublicationTrustTests(
            "test_historical_approval_survives_later_revocation_but_stays_hold")
        self.f.setUp()
        self.inputs = {
            "publication_inputs": self.f.f.inputs,
            "historical_registry_raw": self.f.old_raw,
            "proposed_registry_raw": self.f.new_raw,
            "expected_historical_registry_sha256": self.f.old_pin,
            "expected_proposed_registry_sha256": self.f.new_pin,
            "governance_signatures": self.f.governance,
            "governance_keys": self.f.governors,
            "governance_organizations": self.f.gov_orgs,
            "revoked_governors": set(),
            "witness_registry_binding_signatures": self.f.bindings,
            "expected_witness_registry_binding_sha256": self.f.binding_pin
        }
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"clock-one": public(self.private[0]),
                     "clock-two": public(self.private[1])}
        self.organizations = {"clock-one": "agency-one",
                              "clock-two": "agency-two"}
        self.cutoff = 1810000000
        self.bounds = {"clock-one": [1780000000, 1810000000],
                       "clock-two": [1780000000, 1810000000]}
        self.receipts, self.pins = self.receipt_pair()

    def receipt_pair(self, trust_inputs=None, altered_set=None):
        trust_inputs = self.inputs if trust_inputs is None else trust_inputs
        signed_set = mod._signature_set_digest(
            trust_inputs["publication_inputs"],
            trust_inputs["witness_registry_binding_signatures"]
        ) if altered_set is None else altered_set
        receipts, pins = [], []
        for i, (name, private) in enumerate(
                zip(("clock-one", "clock-two"), self.private)):
            fields = {
                "schema_version": "3.4.0",
                "publication_sha256": trust_inputs["publication_inputs"][
                    "expected_publication_sha256"],
                "witness_binding_sha256": trust_inputs[
                    "expected_witness_registry_binding_sha256"],
                "witness_signature_set_sha256": signed_set,
                "authority_id": name,
                "claimed_observed_at_unix": 1790000000 + i,
                "nonce_sha256": hashlib.sha256(("nonce-" + name).encode()).hexdigest()
            }
            signature = private.sign(mod.DOMAIN + mod.registry._canonical(fields)).hex()
            raw = mod.registry._canonical({
                "receipt": fields, "signature_hex": signature})
            receipts.append(raw)
            pins.append(hashlib.sha256(mod.DOMAIN + raw).hexdigest())
        return receipts, pins

    def check(self, **kw):
        args = {
            "trust_inputs": self.inputs,
            "raw_receipts": self.receipts,
            "expected_receipt_sha256s": self.pins,
            "authority_keys": self.keys,
            "authority_organizations": self.organizations,
            "authority_validity_intervals": self.bounds,
            "revoked_authorities": set(),
            "independently_authenticated_cutoff_unix": self.cutoff
        }
        args.update(kw)
        return mod.verify_independent_signing_time_claim_receipts(**args)

    def test_two_independent_receipts_are_valid_without_signing_time_proof(self):
        result = self.check()
        self.assertTrue(result["signing_time_claim_receipts_valid"], result["reason"])
        self.assertEqual(result["claim_organization_count"], 2)
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_wrong_receipt_pin_and_missing_receipts_denied(self):
        self.assertEqual(self.check(expected_receipt_sha256s=[
            "f" * 64, self.pins[1]])["reason"],
            "independent-signing-time-receipt-pin-mismatch")
        self.assertEqual(self.check(raw_receipts=[])["reason"],
                         "invalid-signing-time-claim-policy")

    def test_signature_forgery_denied(self):
        receipt = mod.registry._decode if False else None
        import json
        entry = json.loads(self.receipts[0].decode("utf-8"))
        entry["signature_hex"] = "0" * 128
        raw = mod.registry._canonical(entry)
        self.assertEqual(self.check(
            raw_receipts=[raw, self.receipts[1]],
            expected_receipt_sha256s=[
                hashlib.sha256(mod.DOMAIN + raw).hexdigest(), self.pins[1]])["reason"],
            "invalid-signing-time-authority-signature")

    def test_replayed_nonce_or_repeated_authority_denied(self):
        self.assertEqual(self.check(
            raw_receipts=[self.receipts[0], self.receipts[0]],
            expected_receipt_sha256s=[self.pins[0], self.pins[0]])["reason"],
            "duplicate-revoked-or-replayed-time-authority")

    def test_revoked_authority_and_same_organization_denied(self):
        self.assertEqual(self.check(revoked_authorities={"clock-one"})["reason"],
                         "duplicate-revoked-or-replayed-time-authority")
        orgs = {"clock-one": "one-org", "clock-two": "one-org"}
        self.assertEqual(self.check(authority_organizations=orgs)["reason"],
                         "insufficient-independent-time-authority-organizations")

    def test_wrong_signature_set_or_registry_binding_denied(self):
        raw, pins = self.receipt_pair(altered_set="f" * 64)
        self.assertEqual(self.check(raw_receipts=raw,
                                    expected_receipt_sha256s=pins)["reason"],
                         "signing-time-claim-fields-or-history-mismatch")
        changed = dict(self.inputs)
        changed["expected_witness_registry_binding_sha256"] = "f" * 64
        self.assertFalse(self.check(trust_inputs=changed)[
            "signing_time_claim_receipts_valid"])

    def test_altered_historical_governance_or_publication_denied(self):
        changed = dict(self.inputs)
        changed["governance_signatures"] = [dict(x) for x in self.f.governance]
        changed["governance_signatures"][0]["signature_hex"] = "0" * 128
        self.assertIn("historical-publication-", self.check(
            trust_inputs=changed)["reason"])
        changed = dict(self.inputs)
        changed["publication_inputs"] = dict(self.inputs["publication_inputs"])
        changed["publication_inputs"]["expected_publication_sha256"] = "f" * 64
        self.assertFalse(self.check(trust_inputs=changed)[
            "signing_time_claim_receipts_valid"])

    def test_cutoff_interval_boolean_time_and_key_reuse_denied(self):
        self.assertEqual(self.check(independently_authenticated_cutoff_unix=True)[
            "reason"], "invalid-signing-time-claim-policy")
        self.assertEqual(self.check(independently_authenticated_cutoff_unix=1789999999)[
            "reason"], "signing-time-claim-fields-or-history-mismatch")
        bounds = dict(self.bounds)
        bounds["clock-one"] = [1800000000, 1810000000]
        self.assertEqual(self.check(authority_validity_intervals=bounds)["reason"],
                         "missing-or-invalid-time-authority-trust")
        keys = {"clock-one": self.keys["clock-one"],
                "clock-two": self.keys["clock-one"]}
        self.assertEqual(self.check(authority_keys=keys)["reason"],
                         "duplicate-time-authority-signing-key")

    def test_noncanonical_rejection_and_wrong_organization_key_denied(self):
        raw = self.receipts[0] + b" "
        self.assertEqual(self.check(raw_receipts=[raw, self.receipts[1]])["reason"],
                         "noncanonical-signing-time-claim-receipt")
        self.assertEqual(self.check(authority_keys={"clock-one": self.keys["clock-one"]})[
            "reason"], "missing-or-invalid-time-authority-trust")


if __name__ == "__main__":
    unittest.main()
