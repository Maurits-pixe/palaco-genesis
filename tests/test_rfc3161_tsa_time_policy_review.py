"""PALACO v3.6 pinned TSA policy OID, calendar time and chronology regressions."""
import hashlib
import importlib.util
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod = load("tsa_time_policy_v36", "tools/rfc3161_tsa_time_policy_review.py")
fixture = load("witness_timestamp_v35_fixture",
               "tests/test_rfc3161_witness_signature_timestamp_binding.py")


class TsaTimePolicyReviewTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.WitnessSignatureTimestampBindingTests(
            "test_ecdsa_tsa_signed_exact_witness_set_always_hold")
        self.f.setUp()
        self.start = int(datetime(2026, 12, 5, 6, 0, tzinfo=timezone.utc).timestamp())
        self.end = int(datetime(2026, 12, 5, 8, 0, tzinfo=timezone.utc).timestamp())
        self.policy = "1.2.3"
        self.inputs = {
            "historical_publication_inputs": self.f.historical,
            "tsa_gate_inputs": self.f.gate,
            "ocsp_der": self.f.tsa.ocsp,
            "expected_ocsp_sha256": hashlib.sha256(self.f.tsa.ocsp).hexdigest(),
            "expected_tsa_policy_oid": self.policy,
            "expected_tsa_policy_sha256": self.policy_pin(self.policy),
            "trusted_window_start_unix": self.start,
            "trusted_window_end_unix": self.end
        }
        self.inputs["independent_time_anchor_sha256"] = self.anchor(self.inputs)

    @staticmethod
    def policy_pin(value):
        return hashlib.sha256(b"PALACO-TSA-POLICY-OID-V3.6\x00" +
                              value.encode("ascii")).hexdigest()

    @staticmethod
    def anchor(values):
        stmt = mod.binding.claims.registry._canonical({
            "schema_version": "3.6.0",
            "tsa_policy_oid": values["expected_tsa_policy_oid"],
            "window_start_unix": values["trusted_window_start_unix"],
            "window_end_unix": values["trusted_window_end_unix"],
            "tsa_certificate_sha256": values["tsa_gate_inputs"][
                "expected_tsa_certificate_sha256"],
            "witness_signature_set_imprint_sha256": values["tsa_gate_inputs"][
                "expected_imprint_sha256"]
        })
        return hashlib.sha256(b"PALACO-TSA-TIME-POLICY-V3.6\x00" + stmt).hexdigest()

    def check(self, **kw):
        args = dict(self.inputs)
        args.update(kw)
        return mod.verify_independent_tsa_time_policy(**args)

    def test_correct_pinned_time_policy_without_time_authorization(self):
        result = self.check()
        self.assertTrue(result["tsa_time_policy_review_valid"], result["reason"])
        self.assertEqual(result["tsa_policy_oid"], self.policy)
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_mismatched_policy_oid_denied_with_valid_external_pin(self):
        args = dict(self.inputs)
        args["expected_tsa_policy_oid"] = "1.2.4"
        args["expected_tsa_policy_sha256"] = self.policy_pin("1.2.4")
        args["independent_time_anchor_sha256"] = self.anchor(args)
        self.assertEqual(self.check(**args)["reason"], "tsa-policy-oid-mismatch")

    def test_mismatched_policy_pin_denied(self):
        self.assertEqual(self.check(expected_tsa_policy_sha256="f" * 64)["reason"],
                         "independent-tsa-policy-oid-pin-mismatch")

    def test_wrong_independent_time_anchor_denied(self):
        self.assertEqual(self.check(independent_time_anchor_sha256="f" * 64)["reason"],
                         "independent-time-policy-anchor-mismatch")

    def test_gen_time_outside_independent_window_denied(self):
        args = dict(self.inputs)
        args["trusted_window_start_unix"] = self.start + 2 * 3600
        args["trusted_window_end_unix"] = self.start + 3 * 3600
        args["independent_time_anchor_sha256"] = self.anchor(args)
        self.assertEqual(self.check(**args)["reason"],
                         "tsa-claimed-time-outside-independent-window")

    def test_invalid_window_and_boolean_timestamp_denied(self):
        self.assertEqual(self.check(trusted_window_start_unix=True)["reason"],
                         "invalid-independent-tsa-time-policy")
        self.assertEqual(self.check(trusted_window_end_unix=self.start - 1)["reason"],
                         "invalid-independent-tsa-time-policy")
        self.assertEqual(self.check(trusted_window_end_unix=self.start + 86401)["reason"],
                         "invalid-independent-tsa-time-policy")

    def test_wrong_tsa_imprint_and_signature_denied(self):
        changed = dict(self.f.gate)
        changed["expected_imprint_sha256"] = "f" * 64
        args = dict(self.inputs)
        args["tsa_gate_inputs"] = changed
        args["independent_time_anchor_sha256"] = self.anchor(args)
        self.assertFalse(self.check(**args)["tsa_time_policy_review_valid"])

    def test_revoked_tsa_or_ocsp_denied(self):
        result = self.check(expected_ocsp_sha256="f" * 64)
        self.assertIn("witness-timestamp-binding-", result["reason"])

    def test_historical_registry_tamper_denied(self):
        historical = dict(self.f.historical)
        historical["expected_historical_registry_sha256"] = "f" * 64
        self.assertIn("witness-timestamp-binding-", self.check(
            historical_publication_inputs=historical)["reason"])


if __name__ == "__main__":
    unittest.main()
