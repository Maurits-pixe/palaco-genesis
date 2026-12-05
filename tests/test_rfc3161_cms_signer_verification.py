"""PALACO v2.7 CMS ECDSA-P256 signed attribute regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "rfc3161_cms_v27", ROOT / "tools/rfc3161_cms_signer_verification.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def der(tag, data):
    if len(data) < 128:
        length = bytes([len(data)])
    else:
        n = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
        length = bytes([128 | len(n)]) + n
    return bytes([tag]) + length + data


def cms_attribute(oid, value):
    return der(0x30, oid + der(0x31, value))


def fixture(private, ski=b"witness-ski", imprint=None, attr_digest=None,
            attr_type=None, signature_algorithm=None, signer_version=3,
            duplicate=False, missing=False, unsorted=False,
            corrupt_signature=False, signer_public=None):
    if imprint is None:
        imprint = hashlib.sha256(b"palaco-evidence").digest()
    tst = der(0x30, (
        der(0x02, b"\x01") + der(0x06, b"\x2a\x03")
        + der(0x30, der(0x30, mod.SHA256_OID) + der(0x04, imprint))
        + der(0x02, b"\x01") + der(0x18, b"20261205070000Z")))
    type_attr = cms_attribute(
        mod.CONTENT_TYPE_ATTR_OID,
        mod.preflight.DATA_TSTINFO_OID if attr_type is None else attr_type)
    digest_attr = cms_attribute(
        mod.MESSAGE_DIGEST_ATTR_OID,
        der(0x04, hashlib.sha256(tst).digest()
            if attr_digest is None else attr_digest))
    attrs = [type_attr, digest_attr]
    if duplicate:
        attrs = [type_attr, type_attr]
    if missing:
        attrs = [type_attr]
    attrs = sorted(attrs)
    if unsorted:
        attrs.reverse()
    attr_content = b"".join(attrs)
    signed_attrs = der(0x31, attr_content)
    signature = private.sign(signed_attrs, ec.ECDSA(hashes.SHA256()))
    if corrupt_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    signerinfo = der(0x30, (
        der(0x02, bytes([signer_version])) + der(0x80, ski)
        + der(0x30, mod.SHA256_OID)
        + der(0xA0, attr_content)
        + der(0x30, mod.ECDSA_SHA256_OID if signature_algorithm is None
              else signature_algorithm)
        + der(0x04, signature)))
    content = der(0x30, mod.preflight.DATA_TSTINFO_OID
                  + der(0xA0, der(0x04, tst)))
    signed_data = der(0x30, (
        der(0x02, b"\x03") + der(0x31, der(0x30, mod.SHA256_OID))
        + content + der(0x31, signerinfo)))
    token = der(0x30, mod.base.SIGNED_DATA_OID + der(0xA0, signed_data))
    response = der(0x30, der(0x30, der(0x02, b"\x00")) + token)
    return response, token, imprint


class CmsSignerVerificationTests(unittest.TestCase):
    def setUp(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.ski = b"pinned-ski-1"
        self.spki = self.private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        self.raw, self.token, self.imprint = fixture(self.private, self.ski)

    def verify(self, raw=None, token=None, imprint=None, ski=None,
               spki=None, spki_pin=None):
        raw = self.raw if raw is None else raw
        token = self.token if token is None else token
        imprint = self.imprint if imprint is None else imprint
        spki = self.spki if spki is None else spki
        spki_pin = hashlib.sha256(spki).hexdigest() if spki_pin is None else spki_pin
        return mod.verify_pinned_cms_signerinfo(
            raw, hashlib.sha256(raw).hexdigest(),
            hashlib.sha256(token).hexdigest(), imprint.hex(),
            self.ski if ski is None else ski, spki, spki_pin)

    def test_correct_ecdsa_signature_verified_but_no_authorization(self):
        out = self.verify()
        self.assertTrue(out["cms_signature_verified"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_altered_signature_denied(self):
        raw, token, _ = fixture(self.private, self.ski, corrupt_signature=True)
        self.assertFalse(self.verify(raw, token)["cms_signature_verified"])

    def test_unsigned_or_wrong_signed_digest_denied(self):
        raw, token, _ = fixture(self.private, self.ski, attr_digest=b"\x00" * 32)
        self.assertIn("cms-signed-messagedigest-mismatch",
                      self.verify(raw, token)["reason"])

    def test_wrong_content_type_attribute_denied(self):
        raw, token, _ = fixture(self.private, self.ski,
                               attr_type=mod.base.SIGNED_DATA_OID)
        self.assertIn("cms-signed-contenttype-mismatch",
                      self.verify(raw, token)["reason"])

    def test_duplicate_missing_or_unsorted_attributes_denied(self):
        for args in ({"duplicate": True}, {"missing": True}, {"unsorted": True}):
            raw, token, _ = fixture(self.private, self.ski, **args)
            self.assertFalse(self.verify(raw, token)["cms_signature_verified"])

    def test_wrong_signer_identifier_denied(self):
        self.assertIn("cms-signer-identifier-mismatch",
                      self.verify(ski=b"wrong-ski")["reason"])

    def test_wrong_spki_and_untrusted_pin_denied(self):
        self.assertEqual(self.verify(spki_pin="f" * 64)["reason"],
                         "cms-signer-spki-pin-mismatch")
        wrong = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertFalse(self.verify(spki=wrong)["cms_signature_verified"])

    def test_unsupported_signer_version_and_algorithm_denied(self):
        raw, token, _ = fixture(self.private, self.ski, signer_version=1)
        self.assertIn("unsupported-cms-signer-version", self.verify(raw, token)["reason"])
        raw, token, _ = fixture(self.private, self.ski,
                               signature_algorithm=mod.SHA256_OID)
        self.assertIn("unsupported-cms-signature-algorithm",
                      self.verify(raw, token)["reason"])

    def test_imprint_mismatch_denied_before_cryptography(self):
        out = self.verify(imprint=b"\xff" * 32)
        self.assertFalse(out["cms_signature_verified"])
        self.assertIn("tstinfo-message-imprint-mismatch", out["reason"])


if __name__ == "__main__":
    unittest.main()
