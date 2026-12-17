"""PALACO v3.5 restricted cryptographic RFC3161 witness-set binding regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography import x509

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mod = load("witness_timestamp_binding_v35",
           "tools/rfc3161_witness_signature_timestamp_binding.py")
v33 = load("v33_test_fixture", "tests/test_rfc3161_publication_witness_trust_succession.py")
v29 = load("v29_test_fixture", "tests/test_rfc3161_ocsp_crl_crosscheck.py")
v27 = load("v27_test_fixture", "tests/test_rfc3161_cms_signer_verification.py")


class WitnessSignatureTimestampBindingTests(unittest.TestCase):
    def setUp(self):
        self.publication = v33.HistoricalWitnessPublicationTrustTests(
            "test_historical_approval_survives_later_revocation_but_stays_hold")
        self.publication.setUp()
        f = self.publication
        self.historical = {
            "publication_inputs": f.f.inputs,
            "historical_registry_raw": f.old_raw,
            "proposed_registry_raw": f.new_raw,
            "expected_historical_registry_sha256": f.old_pin,
            "expected_proposed_registry_sha256": f.new_pin,
            "governance_signatures": f.governance,
            "governance_keys": f.governors,
            "governance_organizations": f.gov_orgs,
            "revoked_governors": set(),
            "witness_registry_binding_signatures": f.bindings,
            "expected_witness_registry_binding_sha256": f.binding_pin
        }
        self.tsa = v29.IssuerOcspCrosscheckTests(
            "test_signed_issuer_good_ocsp_and_crl_stay_hold")
        self.tsa.setUp()
        signature_digest = mod.claims._signature_set_digest(
            self.historical["publication_inputs"],
            self.historical["witness_registry_binding_signatures"])
        self.expected_imprint = mod._imprint(signature_digest)
        self.token_response, self.token, _ = v27.fixture(
            self.tsa.f.tsa_key, self.tsa.f.ski,
            imprint=bytes.fromhex(self.expected_imprint))
        self.gate = dict(self.tsa.inputs)
        self.gate.update({
            "raw_response": self.token_response,
            "expected_response_sha256": hashlib.sha256(self.token_response).hexdigest(),
            "expected_token_sha256": hashlib.sha256(self.token).hexdigest(),
            "expected_imprint_sha256": self.expected_imprint})

    def check(self, **kwargs):
        params = {
            "historical_publication_inputs": self.historical,
            "tsa_gate_inputs": self.gate,
            "ocsp_der": self.tsa.ocsp,
            "expected_ocsp_sha256": hashlib.sha256(self.tsa.ocsp).hexdigest()}
        params.update(kwargs)
        return mod.verify_witness_signature_set_timestamp_binding(**params)

    def test_ecdsa_tsa_signed_exact_witness_set_always_hold(self):
        result = self.check()
        self.assertTrue(result["witness_signature_timestamp_binding_valid"], result["reason"])
        self.assertTrue(result["cms_signature_verified"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_wrong_expected_imprint_denied(self):
        changed = dict(self.gate)
        changed["expected_imprint_sha256"] = "f" * 64
        self.assertEqual(self.check(tsa_gate_inputs=changed)["reason"],
                         "witness-signature-set-imprint-mismatch")

    def test_tampered_cms_signature_denied(self):
        altered = bytearray(self.token_response)
        altered[-1] ^= 1
        changed = dict(self.gate)
        changed["raw_response"] = bytes(altered)
        changed["expected_response_sha256"] = hashlib.sha256(altered).hexdigest()
        self.assertFalse(self.check(tsa_gate_inputs=changed)[
            "witness_signature_timestamp_binding_valid"])

    def test_untrusted_root_or_crl_pin_denied(self):
        for key in ("expected_trust_root_sha256", "expected_crl_sha256"):
            changed = dict(self.gate)
            changed[key] = "f" * 64
            self.assertIn("tsa-ocsp-crl-", self.check(tsa_gate_inputs=changed)["reason"])

    def test_revoked_tsa_certificate_denied(self):
        crl = v29.fixture.signed_crl(self.tsa.f.root_name, self.tsa.f.root_key,
                                     revoked=True)
        changed = dict(self.gate)
        changed["signed_crl_der"] = crl
        changed["expected_crl_sha256"] = hashlib.sha256(crl).hexdigest()
        self.assertIn("revoked-tsa-certificate", self.check(tsa_gate_inputs=changed)["reason"])

    def test_wrong_ocsp_pin_or_revoked_status_denied(self):
        self.assertEqual(self.check(expected_ocsp_sha256="f" * 64)["reason"],
                         "tsa-ocsp-crl-independent-ocsp-pin-mismatch")
        revoked = self.tsa.generate(status=mod.ocsp.ocsp.OCSPCertStatus.REVOKED)
        self.assertFalse(self.check(
            ocsp_der=revoked,
            expected_ocsp_sha256=hashlib.sha256(revoked).hexdigest())[
                "witness_signature_timestamp_binding_valid"])

    def test_rewritten_witness_signature_set_denied(self):
        changed = dict(self.historical)
        changed["witness_registry_binding_signatures"] = [
            dict(item) for item in changed["witness_registry_binding_signatures"]]
        changed["witness_registry_binding_signatures"][0]["signature_hex"] = "0" * 128
        self.assertIn("historical-publication-", self.check(
            historical_publication_inputs=changed)["reason"])

    def test_governance_and_historical_registry_mismatch_denied(self):
        changed = dict(self.historical)
        changed["expected_historical_registry_sha256"] = "f" * 64
        self.assertIn("historical-publication-", self.check(
            historical_publication_inputs=changed)["reason"])

    def test_input_policy_and_missing_ocsp_denied(self):
        self.assertEqual(self.check(expected_ocsp_sha256="bad")["reason"],
                         "invalid-historical-publication-or-tsa-policy")
        self.assertFalse(self.check(ocsp_der=b"")[
            "witness_signature_timestamp_binding_valid"])


if __name__ == "__main__":
    unittest.main()
