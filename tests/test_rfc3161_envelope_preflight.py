"""PALACO v2.5 strict RFC 3161 DER envelope intake regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "rfc3161_envelope_preflight_v25", ROOT / "tools/rfc3161_envelope_preflight.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def der(tag, content):
    length = len(content)
    if length < 128:
        prefix = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        prefix = bytes([128 | len(raw)]) + raw
    return bytes([tag]) + prefix + content


def make_response(status=0, oid=None, signed_content=None):
    if oid is None:
        oid = mod.SIGNED_DATA_OID
    if signed_content is None:
        signed_content = der(0x30, der(0x02, b"\x01"))
    token = der(0x30, oid + der(0xA0, signed_content))
    return der(0x30, der(0x30, der(0x02, bytes([status]))) + token), token


class Rfc3161EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.response, self.token = make_response()

    def inspect(self, response=None, token=None, response_pin=None, token_pin=None):
        response = self.response if response is None else response
        token = self.token if token is None else token
        return mod.inspect_pinned_rfc3161_response(
            response,
            hashlib.sha256(response).hexdigest() if response_pin is None else response_pin,
            hashlib.sha256(token).hexdigest() if token_pin is None else token_pin)

    def test_synthetic_der_envelope_is_not_cryptographic_validation(self):
        result = self.inspect()
        self.assertTrue(result["rfc3161_envelope_valid"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_missing_and_mismatched_independent_pins_denied(self):
        self.assertEqual(self.inspect(response_pin="")["reason"],
                         "missing-independent-rfc3161-byte-pins")
        self.assertEqual(self.inspect(response_pin="f" * 64)["reason"],
                         "rfc3161-response-pin-mismatch")
        self.assertEqual(self.inspect(token_pin="f" * 64)["reason"],
                         "timestamp-token-independent-pin-mismatch")

    def test_failed_or_nonstandard_pki_status_denied(self):
        for status in (2, 3, 5):
            response, token = make_response(status)
            self.assertEqual(self.inspect(response, token)["reason"],
                             "non-granted-pki-status")

    def test_wrong_content_type_and_missing_token_denied(self):
        response, token = make_response(oid=bytes.fromhex("06092a864886f70d010701"))
        self.assertEqual(self.inspect(response, token)["reason"],
                         "missing-cms-signeddata-oid")
        empty = der(0x30, der(0x30, der(0x02, b"\x00")))
        self.assertEqual(self.inspect(empty)["reason"], "missing-timestamp-token")

    def test_indefinite_or_nonminimal_der_length_denied(self):
        raw = b"\x30\x80" + self.response[2:] + b"\x00\x00"
        self.assertEqual(self.inspect(raw)["reason"], "indefinite-der-length")
        raw = b"\x30\x81" + bytes([len(self.response) - 2]) + self.response[2:]
        self.assertEqual(self.inspect(raw)["reason"], "nonminimal-der-length")

    def test_truncation_and_trailing_bytes_denied(self):
        self.assertEqual(self.inspect(self.response[:-1])["reason"], "der-overrun")
        self.assertEqual(self.inspect(self.response + b"\x00")["reason"],
                         "unexpected-der-object")

    def test_boolean_and_negative_status_integer_denied(self):
        negative = der(0x30, der(0x30, der(0x02, b"\xff")) + self.token)
        self.assertEqual(self.inspect(negative)["reason"], "invalid-pki-status-integer")
        nonminimal = der(0x30, der(0x30, der(0x02, b"\x00\x00")) + self.token)
        self.assertEqual(self.inspect(nonminimal)["reason"], "nonminimal-pki-status-integer")

    def test_cms_wrapper_and_budget_rejected(self):
        token = der(0x30, mod.SIGNED_DATA_OID + der(0x04, b"abc"))
        resp = der(0x30, der(0x30, der(0x02, b"\x00")) + token)
        self.assertEqual(self.inspect(resp, token)["reason"], "invalid-cms-content-wrapper")
        self.assertEqual(self.inspect(b"x" * (mod.MAX_RESPONSE_BYTES + 1))["reason"],
                         "invalid-rfc3161-response-byte-budget")

    def test_granted_with_mods_status_one_is_preflight_only(self):
        response, token = make_response(status=1)
        result = self.inspect(response, token)
        self.assertTrue(result["rfc3161_envelope_valid"])
        self.assertEqual(result["pki_status"], 1)
        self.assertFalse(result["rfc3161_validated"])


if __name__ == "__main__":
    unittest.main()
