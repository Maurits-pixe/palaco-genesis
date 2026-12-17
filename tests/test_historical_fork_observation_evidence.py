"""PALACO v2.3 independent historical observation regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "observation_v23", ROOT / "tools/historical_fork_observation_evidence.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "historical_fork_fixture_v22", ROOT / "tests/test_historical_fork_witness_trust.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


class HistoricalObservationTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalWitnessTrustTests(
            "test_historical_witness_valid_even_when_later_revoked")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        inner = f.f
        self.inputs = {
            "previous_registry_raw": f.old_raw,
            "current_registry_raw": f.new_raw,
            "expected_previous_registry_sha256": f.old_pin,
            "expected_current_registry_sha256": f.new_pin,
            "governance_signatures": f.gov_sigs,
            "governance_keys": f.gkeys,
            "governance_organizations": f.gorgs,
            "revoked_governors": set(),
            "raw_historical_binding": f.binding,
            "expected_historical_binding_sha256": f.binding_pin,
            "predecessor_db": inner.old, "predecessor_head": inner.op[0],
            "predecessor_count": inner.op[1],
            "candidate_a_db": inner.a, "candidate_a_head": inner.ap[0],
            "candidate_a_count": inner.ap[1],
            "candidate_a_evidence": inner.ae, "candidate_a_evidence_pin": inner.ah,
            "candidate_b_db": inner.b, "candidate_b_head": inner.bp[0],
            "candidate_b_count": inner.bp[1],
            "candidate_b_evidence": inner.be, "candidate_b_evidence_pin": inner.bh,
            "witness_signatures": inner.signatures,
        }
        self.cutoff = 1800000000
        self.time = 1790000000
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {
            name: p.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw).hex()
            for name, p in zip(("observer-a", "observer-b"), self.private)}
        self.orgs = {"observer-a": "org-one", "observer-b": "org-two"}
        self.prepare()

    def prepare(self):
        statement = mod._expected_observation(self.inputs, self.time)
        self.raw = mod.registry._canonical(statement)
        self.pin = hashlib.sha256(mod.OBSERVATION_DOMAIN + self.raw).hexdigest()
        self.sigs = [
            {"observer_id": oid,
             "signature_hex": private.sign(mod.OBSERVATION_DOMAIN + self.raw).hex()}
            for oid, private in zip(("observer-a", "observer-b"), self.private)]

    def check(self, **overrides):
        kwargs = dict(
            historical_inputs=self.inputs,
            observation_raw=self.raw,
            expected_observation_sha256=self.pin,
            independent_cutoff_unix=self.cutoff,
            observer_signatures=self.sigs,
            observer_public_keys=self.keys,
            observer_organizations=self.orgs,
            revoked_observers=set())
        kwargs.update(overrides)
        return mod.verify_historical_fork_observation(**kwargs)

    def test_dual_observers_validate_but_never_prove_signature_creation_time(self):
        out = self.check()
        self.assertTrue(out["historical_observation_valid"])
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_observation_after_independent_cutoff_denied(self):
        self.assertEqual(self.check(independent_cutoff_unix=self.time - 1)["reason"],
                         "observation-after-independent-cutoff")

    def test_missing_or_changed_observation_pin_denied(self):
        self.assertEqual(self.check(expected_observation_sha256="")["reason"],
                         "missing-independent-observation-pins")
        self.assertEqual(self.check(expected_observation_sha256="f" * 64)["reason"],
                         "independent-observation-pin-mismatch")

    def test_fork_witness_signature_substitution_denied(self):
        changed = dict(self.inputs)
        altered = [dict(x) for x in self.inputs["witness_signatures"]]
        altered[0]["signature_hex"] = "0" * 128
        changed["witness_signatures"] = altered
        self.assertEqual(self.check(historical_inputs=changed)["reason"],
                         "historical-observation-binding-mismatch")

    def test_duplicate_key_or_same_organization_denied(self):
        self.assertEqual(self.check(observer_organizations={
            "observer-a": "same", "observer-b": "same"})["reason"],
            "insufficient-independent-observer-organizations")
        sigs = [dict(x) for x in self.sigs]
        sigs[1]["signature_hex"] = sigs[0]["signature_hex"]
        self.assertEqual(self.check(observer_signatures=sigs, observer_public_keys={
            "observer-a": self.keys["observer-a"],
            "observer-b": self.keys["observer-a"]})["reason"],
            "duplicate-observer-signing-key")

    def test_revoked_or_tampered_observer_denied(self):
        self.assertEqual(self.check(revoked_observers={"observer-a"})["reason"],
                         "duplicate-or-revoked-observer")
        signatures = [dict(x) for x in self.sigs]
        signatures[1]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(observer_signatures=signatures)["reason"],
                         "invalid-observer-signature")

    def test_bad_evidence_size_or_noncanonical_json_denied(self):
        self.assertEqual(self.check(observation_raw=b"x" * 4097)["reason"],
                         "invalid-observation-evidence-policy")
        self.assertEqual(self.check(observation_raw=self.raw + b" ")["reason"],
                         "noncanonical-observation-evidence")

    def test_historical_registry_rewrite_denied_even_with_valid_observers(self):
        broken = dict(self.inputs)
        broken["expected_previous_registry_sha256"] = "f" * 64
        # The exact statement binding is checked before historical review.
        self.assertEqual(self.check(historical_inputs=broken)["reason"],
                         "historical-observation-binding-mismatch")


if __name__ == "__main__":
    unittest.main()
