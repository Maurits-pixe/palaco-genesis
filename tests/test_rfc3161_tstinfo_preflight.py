"""PALACO v2.6 CMS SignedData/TSTInfo structural intake regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "rfc3161_tstinfo_v26", ROOT / "tools/rfc3161_tstinfo_preflight.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def der(tag, data):
    if len(data) < 128:
        length = bytes([len(data)])
    else:
        n = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
        length = bytes([128 | len(n)]) + n
    return bytes([tag]) + length + data


def fixture(imprint=None, nonce=None, oid=None, cms_alg=None, signers=None,
            certificates=False, gen_time=None):
    if imprint is None:
        imprint = hashlib.sha256(b"palaco-evidence").digest()
    alg = der(0x30, mod.SHA256_OID)
    imprint_field = der(0x30, alg + der(0x04, imprint))
    timestamp = der(0x18, gen_time if gen_time is not None else b"20261205070000Z")
    tst = (der(0x02, b"\x01") + der(0x06, b"\x2a\x03")
           + imprint_field + der(0x02, b"\x01") + timestamp)
    if nonce is not None:
        tst += der(0x02, nonce)
    tst = der(0x30, tst)
    content = der(0x30, (mod.DATA_TSTINFO_OID if oid is None else oid)
                  + der(0xA0, der(0x04, tst)))
    digest_alg = der(0x31, der(0x30, mod.SHA256_OID if cms_alg is None else cms_alg))
    infos = der(0x31, der(0x30, der(0x02, b"\x01"))
                if signers is None else signers)
    signed = der(0x30, der(0x02, b"\x01") + digest_alg + content
                 + (der(0xA0, b"\x00") if certificates else b"") + infos)
    token = der(0x30, mod.base.SIGNED_DATA_OID + der(0xA0, signed))
    response = der(0x30, der(0x30, der(0x02, b"\x00")) + token)
    return response, token, imprint


class Rfc3161TstInfoPreflightTests(unittest.TestCase):
    def setUp(self):
        self.raw, self.token, self.imprint = fixture()

    def check(self, raw=None, token=None, imprint=None, nonce=None):
        raw = self.raw if raw is None else raw
        token = self.token if token is None else token
        digest = self.imprint if imprint is None else imprint
        return mod.inspect_pinned_rfc3161_tstinfo(
            raw, hashlib.sha256(raw).hexdigest(),
            hashlib.sha256(token).hexdigest(), digest.hex(), nonce)

    def test_synthetic_tstinfo_accepts_structure_not_signature(self):
        out = self.check()
        self.assertTrue(out["rfc3161_content_preflight_valid"])
        self.assertFalse(out["cms_signature_verified"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_wrong_imprint_denied(self):
        self.assertEqual(self.check(imprint=b"\xff" * 32)["reason"],
                         "tstinfo-message-imprint-mismatch")

    def test_unsupported_content_type_denied(self):
        raw, token, _ = fixture(oid=mod.base.SIGNED_DATA_OID)
        self.assertEqual(self.check(raw, token)["reason"],
                         "incorrect-tstinfo-content-type")

    def test_unsupported_digest_algorithm_denied(self):
        bad = bytes.fromhex("0609608648016503040202")
        raw, token, _ = fixture(cms_alg=bad)
        self.assertEqual(self.check(raw, token)["reason"],
                         "unsupported-cms-digest-algorithm")

    def test_unverified_embedded_certificates_denied(self):
        raw, token, _ = fixture(certificates=True)
        self.assertEqual(self.check(raw, token)["reason"],
                         "unverified-cms-certificates-or-revocations")

    def test_missing_signerinfos_denied(self):
        raw, token, _ = fixture(signers=b"")
        self.assertEqual(self.check(raw, token)["reason"],
                         "missing-or-unverified-cms-signers")

    def test_valid_nonce_must_match_exactly(self):
        raw, token, _ = fixture(nonce=b"\x01")
        self.assertTrue(self.check(raw, token, nonce=b"\x01")["rfc3161_content_preflight_valid"])
        self.assertEqual(self.check(raw, token, nonce=b"\x02")["reason"],
                         "tstinfo-nonce-mismatch")

    def test_invalid_claimed_generation_time_denied(self):
        raw, token, _ = fixture(gen_time=b"20261205070000+0100")
        self.assertEqual(self.check(raw, token)["reason"],
                         "unsupported-tstinfo-generation-time")

    def test_malformed_imprint_pin_denied(self):
        result = mod.inspect_pinned_rfc3161_tstinfo(
            self.raw, hashlib.sha256(self.raw).hexdigest(),
            hashlib.sha256(self.token).hexdigest(), "z" * 64)
        self.assertEqual(result["reason"], "invalid-independent-imprint-or-nonce-policy")


if __name__ == "__main__":
    unittest.main()
