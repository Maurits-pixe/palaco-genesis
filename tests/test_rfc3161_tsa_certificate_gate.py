"""PALACO v2.8 pinned TSA direct-CA and signed-CRL regressions."""
import hashlib
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "tsa_certificate_gate_v28", ROOT / "tools/rfc3161_tsa_certificate_gate.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "cms_signer_v27_fixture", ROOT / "tests/test_rfc3161_cms_signer_verification.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)
UTC = timezone.utc
T = datetime(2026, 12, 5, 6, 0, tzinfo=UTC)


def name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def keyusage(ca):
    return x509.KeyUsage(
        digital_signature=not ca, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=ca,
        crl_sign=ca, encipher_only=False, decipher_only=False)


def signed_cert(subject, issuer, pub, signing, ca, eku=True, serial=10,
                expires=T + timedelta(days=30)):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
         .public_key(pub).serial_number(serial)
         .not_valid_before(T - timedelta(days=1)).not_valid_after(expires)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
         .add_extension(keyusage(ca), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if not ca and eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                            critical=True)
    return b.sign(signing, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def signed_crl(root_subject, root_key, revoked=False, stale=False, wrong_signer=None):
    b = (x509.CertificateRevocationListBuilder().issuer_name(root_subject)
         .last_update(T - timedelta(days=2))
         .next_update(T - timedelta(days=1) if stale else T + timedelta(days=10)))
    if revoked:
        rev = (x509.RevokedCertificateBuilder().serial_number(10)
               .revocation_date(T - timedelta(hours=10)).build())
        b = b.add_revoked_certificate(rev)
    return b.sign(wrong_signer or root_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER)


class TsaCertificateGateTests(unittest.TestCase):
    def setUp(self):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.tsa_key = ec.generate_private_key(ec.SECP256R1())
        self.root_name = name("Independent test CA")
        self.leaf_name = name("PALACO test TSA")
        self.root = signed_cert(self.root_name, self.root_name,
                                self.root_key.public_key(), self.root_key, True,
                                serial=100)
        self.tsa = signed_cert(self.leaf_name, self.root_name,
                               self.tsa_key.public_key(), self.root_key, False)
        leaf = x509.load_der_x509_certificate(self.tsa)
        self.ski = leaf.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value.digest
        self.raw, self.token, self.imprint = fixture.fixture(
            self.tsa_key, self.ski)
        self.crl = signed_crl(self.root_name, self.root_key)

    def verify(self, **changes):
        args = {
            "raw_response": self.raw,
            "expected_response_sha256": hashlib.sha256(self.raw).hexdigest(),
            "expected_token_sha256": hashlib.sha256(self.token).hexdigest(),
            "expected_imprint_sha256": self.imprint.hex(),
            "trusted_signer_ski": self.ski,
            "tsa_certificate_der": self.tsa,
            "expected_tsa_certificate_sha256": hashlib.sha256(self.tsa).hexdigest(),
            "trust_root_der": self.root,
            "expected_trust_root_sha256": hashlib.sha256(self.root).hexdigest(),
            "signed_crl_der": self.crl,
            "expected_crl_sha256": hashlib.sha256(self.crl).hexdigest(),
            "externally_pinned_evaluation_unix": int(T.timestamp()),
        }
        args.update(changes)
        return mod.verify_pinned_tsa_certificate_and_crl(**args)

    def test_pinned_cert_ca_crl_and_cms_pass_but_never_authorize(self):
        result = self.verify()
        self.assertTrue(result["tsa_certificate_gate_valid"])
        self.assertTrue(result["cms_signature_verified"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_mismatched_trust_anchor_or_crl_pin_denied(self):
        self.assertEqual(self.verify(expected_trust_root_sha256="f" * 64)["reason"],
                         "independent-x509-evidence-pin-mismatch")
        self.assertEqual(self.verify(expected_crl_sha256="f" * 64)["reason"],
                         "independent-x509-evidence-pin-mismatch")

    def test_revoked_leaf_certificate_denied(self):
        crl = signed_crl(self.root_name, self.root_key, revoked=True)
        self.assertIn("revoked-tsa-certificate", self.verify(
            signed_crl_der=crl, expected_crl_sha256=hashlib.sha256(crl).hexdigest())["reason"])

    def test_expired_leaf_and_stale_crl_denied(self):
        expired = signed_cert(self.leaf_name, self.root_name, self.tsa_key.public_key(),
                              self.root_key, False, expires=T - timedelta(hours=1))
        self.assertIn("certificate-outside-external-evaluation-time", self.verify(
            tsa_certificate_der=expired,
            expected_tsa_certificate_sha256=hashlib.sha256(expired).hexdigest())["reason"])
        crl = signed_crl(self.root_name, self.root_key, stale=True)
        self.assertIn("stale-or-future-x509-crl", self.verify(
            signed_crl_der=crl, expected_crl_sha256=hashlib.sha256(crl).hexdigest())["reason"])

    def test_missing_tsa_eku_denied(self):
        cert = signed_cert(self.leaf_name, self.root_name,
                           self.tsa_key.public_key(), self.root_key, False, eku=False)
        self.assertFalse(self.verify(
            tsa_certificate_der=cert,
            expected_tsa_certificate_sha256=hashlib.sha256(cert).hexdigest())["tsa_certificate_gate_valid"])

    def test_untrusted_root_or_forged_crl_signature_denied(self):
        other = ec.generate_private_key(ec.SECP256R1())
        crl = signed_crl(self.root_name, self.root_key, wrong_signer=other)
        self.assertFalse(self.verify(
            signed_crl_der=crl,
            expected_crl_sha256=hashlib.sha256(crl).hexdigest())["tsa_certificate_gate_valid"])
        fake_root = signed_cert(name("Other CA"), name("Other CA"),
                                other.public_key(), other, True, serial=101)
        self.assertFalse(self.verify(
            trust_root_der=fake_root,
            expected_trust_root_sha256=hashlib.sha256(fake_root).hexdigest())["tsa_certificate_gate_valid"])

    def test_wrong_signer_ski_denied(self):
        self.assertIn("tsa-certificate-signer-ski-mismatch",
                      self.verify(trusted_signer_ski=b"wrong-ski")["reason"])

    def test_mismatched_signed_tstinfo_denied(self):
        self.assertFalse(self.verify(
            expected_imprint_sha256="f" * 64)["tsa_certificate_gate_valid"])

    def test_boolean_evaluation_and_missing_crl_denied(self):
        self.assertEqual(self.verify(
            externally_pinned_evaluation_unix=True)["reason"],
            "missing-authenticated-x509-policy")
        self.assertEqual(self.verify(signed_crl_der=b"")["reason"],
                         "invalid-x509-evidence-byte-budget")


if __name__ == "__main__":
    unittest.main()
