"""PALACO v2.9 issuer-signed OCSP + CRL cross-check regressions."""
import hashlib
import importlib.util
import unittest
from datetime import timedelta
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "rfc3161_ocsp_v29", ROOT / "tools/rfc3161_ocsp_crl_crosscheck.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "v28_tsa_gate_fixture", ROOT / "tests/test_rfc3161_tsa_certificate_gate.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


def make_ocsp(leaf, issuer, key, status=ocsp.OCSPCertStatus.GOOD,
              stale=False, bad_certid=False, bad_signer=None,
              responder_cert=None):
    if bad_certid:
        leaf = x509.load_der_x509_certificate(fixture.signed_cert(
            fixture.name("Unrelated leaf"), issuer.subject,
            ec.generate_private_key(ec.SECP256R1()).public_key(), key, False,
            serial=999))
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=leaf, issuer=issuer, algorithm=hashes.SHA256(),
        cert_status=status, this_update=fixture.T - timedelta(hours=5),
        next_update=fixture.T - timedelta(hours=1) if stale
        else fixture.T + timedelta(days=2),
        revocation_time=fixture.T - timedelta(hours=6)
        if status is ocsp.OCSPCertStatus.REVOKED else None,
        revocation_reason=x509.ReasonFlags.key_compromise
        if status is ocsp.OCSPCertStatus.REVOKED else None)
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.NAME, responder_cert or issuer)
    return builder.sign(private_key=bad_signer or key, algorithm=hashes.SHA256()).public_bytes(
        serialization.Encoding.DER)


class IssuerOcspCrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.TsaCertificateGateTests(
            "test_pinned_cert_ca_crl_and_cms_pass_but_never_authorize")
        self.f.setUp()
        leaf = x509.load_der_x509_certificate(self.f.tsa)
        issuer = x509.load_der_x509_certificate(self.f.root)
        self.ocsp = make_ocsp(leaf, issuer, self.f.root_key)
        self.inputs = {
            "raw_response": self.f.raw,
            "expected_response_sha256": hashlib.sha256(self.f.raw).hexdigest(),
            "expected_token_sha256": hashlib.sha256(self.f.token).hexdigest(),
            "expected_imprint_sha256": self.f.imprint.hex(),
            "trusted_signer_ski": self.f.ski,
            "tsa_certificate_der": self.f.tsa,
            "expected_tsa_certificate_sha256": hashlib.sha256(self.f.tsa).hexdigest(),
            "trust_root_der": self.f.root,
            "expected_trust_root_sha256": hashlib.sha256(self.f.root).hexdigest(),
            "signed_crl_der": self.f.crl,
            "expected_crl_sha256": hashlib.sha256(self.f.crl).hexdigest(),
            "externally_pinned_evaluation_unix": int(fixture.T.timestamp()),
        }

    def check(self, der=None, **changes):
        der = self.ocsp if der is None else der
        inp = dict(self.inputs)
        inp.update(changes.pop("gate_changes", {}))
        return mod.verify_pinned_issuer_ocsp_and_crl(
            inp, der, changes.pop("ocsp_pin", hashlib.sha256(der).hexdigest()))

    def generate(self, **kw):
        return make_ocsp(x509.load_der_x509_certificate(self.f.tsa),
                         x509.load_der_x509_certificate(self.f.root),
                         self.f.root_key, **kw)

    def test_signed_issuer_good_ocsp_and_crl_stay_hold(self):
        result = self.check()
        self.assertTrue(result["ocsp_crl_consistent"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_wrong_external_ocsp_pin_denied(self):
        self.assertEqual(self.check(ocsp_pin="f" * 64)["reason"],
                         "independent-ocsp-pin-mismatch")

    def test_revoked_and_unknown_ocsp_status_denied(self):
        for status in (ocsp.OCSPCertStatus.REVOKED, ocsp.OCSPCertStatus.UNKNOWN):
            self.assertIn("ocsp-revoked-or-unknown-tsa",
                          self.check(self.generate(status=status))["reason"])

    def test_stale_ocsp_denied(self):
        self.assertIn("stale-or-future-ocsp-status",
                      self.check(self.generate(stale=True))["reason"])

    def test_wrong_certid_and_responder_denied(self):
        self.assertIn("ocsp-certid-does-not-match-tsa",
                      self.check(self.generate(bad_certid=True))["reason"])
        different = fixture.signed_cert(
            fixture.name("Untrusted OCSP responder"), self.f.root_name,
            self.f.root_key.public_key(), self.f.root_key, True, serial=103)
        self.assertIn("unsupported-ocsp-responder",
                      self.check(self.generate(responder_cert=x509.load_der_x509_certificate(
                          different)))["reason"])

    def test_forged_ocsp_signature_denied(self):
        tampered = bytearray(self.ocsp)
        tampered[-1] ^= 1
        result = self.check(bytes(tampered))
        self.assertFalse(result["ocsp_crl_consistent"])

    def test_good_ocsp_cannot_override_revoked_crl(self):
        crl = fixture.signed_crl(self.f.root_name, self.f.root_key, revoked=True)
        result = self.check(gate_changes={
            "signed_crl_der": crl,
            "expected_crl_sha256": hashlib.sha256(crl).hexdigest()})
        self.assertFalse(result["ocsp_crl_consistent"])
        self.assertIn("revoked-tsa-certificate", result["reason"])

    def test_missing_ocsp_and_boolean_input_denied(self):
        self.assertEqual(self.check(der=b"")["reason"],
                         "missing-authenticated-ocsp-evidence")
        self.assertEqual(mod.verify_pinned_issuer_ocsp_and_crl(
            self.inputs, self.ocsp, None)["reason"],
            "missing-authenticated-ocsp-evidence")

    def test_tampered_cms_evidence_denied_before_ocsp_acceptance(self):
        inp = {"expected_imprint_sha256": "f" * 64}
        result = self.check(gate_changes=inp)
        self.assertFalse(result["ocsp_crl_consistent"])
        self.assertIn("tsa-crl-", result["reason"])


if __name__ == "__main__":
    unittest.main()
