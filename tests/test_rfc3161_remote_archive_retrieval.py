"""PALACO v4.4 independent signed remote archive freshness regressions (offline)."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("remote_archive_retrieval_v44",
           "tools/rfc3161_remote_archive_retrieval.py")
fixture = load("archive_custody_fixture_v43",
               "tests/test_rfc3161_archive_receipt_custody_challenge.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class RemoteArchiveRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentReceiptCustodyChallengeTests(
            "test_quorum_for_all_receipt_ordinals_stays_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"remote-a": public(self.private[0]),
                     "remote-b": public(self.private[1])}
        self.orgs = {"remote-a": "remote-institution-a",
                     "remote-b": "remote-institution-b"}
        self.endpoints = {
            "remote-a": "https://archive-a.example.org/v4.4/receipt.json",
            "remote-b": "https://archive-b.example.org/v4.4/receipt.json"}
        self.spki = {"remote-a": "a" * 64, "remote-b": "b" * 64}
        self.now = 1797000000
        self.nonce = hashlib.sha256(b"fresh-out-of-band-v44-nonce").hexdigest()
        self.responses = self.make_responses()

    def make_responses(self, **overrides):
        upstream = mod.custody.verify_independent_archive_receipt_custody(**self.f.args)
        self.assertTrue(upstream["archive_receipt_custody_valid"])
        result = {}
        for archive, private in zip(("remote-a", "remote-b"), self.private):
            claim = {
                "schema_version": "4.4.0", "archive_id": archive,
                "custody_challenge_sha256": upstream["custody_challenge_sha256"],
                "challenge_nonce_sha256": upstream["challenge_nonce_sha256"],
                "terminal_receipt_sha256": upstream["terminal_receipt_sha256"],
                "receipt_sequence_digest_sha256":
                    upstream["receipt_sequence_digest_sha256"],
                "request_nonce_sha256": self.nonce,
                "observed_at_unix": self.now - 200}
            claim.update(overrides)
            signature = private.sign(mod.DOMAIN + mod.registry._canonical(claim)).hex()
            result[self.endpoints[archive]] = mod.registry._canonical({
                "claim": claim, "signature_hex": signature})
        return result

    def fake_fetch(self, url, pin):
        self.assertIn(pin, self.spki.values())
        return self.responses[url]

    def check(self, **kw):
        args = {
            "custody_inputs": self.f.args,
            "archive_endpoints": self.endpoints,
            "trusted_archive_keys": self.keys,
            "archive_organizations": self.orgs,
            "revoked_archives": set(),
            "expected_spki_pins": self.spki,
            "externally_authenticated_now_unix": self.now,
            "request_nonce_sha256": self.nonce,
            "fetcher": self.fake_fetch}
        args.update(kw)
        return mod.verify_independent_remote_archive_freshness(**args)

    def test_two_independent_responses_valid_but_stay_hold(self):
        result = self.check()
        self.assertTrue(result["remote_archive_freshness_valid"], result["reason"])
        self.assertEqual(result["archive_count"], 2)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_bad_endpoint_scheme_port_ip_and_userinfo_denied(self):
        for url in (
            "http://archive-a.example.org/v4.4/receipt.json",
            "https://127.0.0.1/v4.4/receipt.json",
            "https://archive-a.example.org:8443/v4.4/receipt.json",
            "https://attacker@archive-a.example.org/v4.4/receipt.json",
            "https://archive-a.example.org/v4.4/receipt.json?x=1",
            "https://archive-a.example.org/%2Fv4.4/receipt.json"):
            with self.assertRaises(ValueError):
                mod._endpoint(url)
        urls = dict(self.endpoints)
        urls["remote-a"] = "http://archive-a.example.org/v4.4/receipt.json"
        self.assertEqual(self.check(archive_endpoints=urls)["reason"],
                         "unverified-external-archive-ValueError")

    def test_expired_future_and_boolean_time_rejected(self):
        for when in (self.now - 3601, self.now + 1):
            self.responses = self.make_responses(observed_at_unix=when)
            self.assertEqual(self.check()["reason"],
                             "archive-freshness-or-evidence-binding-mismatch")
        self.assertEqual(self.check(externally_authenticated_now_unix=True)["reason"],
                         "invalid-external-archive-freshness-policy")

    def test_nonce_and_original_custody_binding_mismatch_denied(self):
        self.responses = self.make_responses(request_nonce_sha256="f" * 64)
        self.assertEqual(self.check()["reason"],
                         "archive-freshness-or-evidence-binding-mismatch")
        self.responses = self.make_responses(terminal_receipt_sha256="f" * 64)
        self.assertEqual(self.check()["reason"],
                         "archive-freshness-or-evidence-binding-mismatch")

    def test_forged_remote_signature_or_noncanonical_encoding_denied(self):
        import json
        entry = json.loads(self.responses[self.endpoints["remote-a"]].decode())
        entry["signature_hex"] = "0" * 128
        self.responses[self.endpoints["remote-a"]] = mod.registry._canonical(entry)
        self.assertEqual(self.check()["reason"],
                         "unverified-external-archive-InvalidSignature")
        self.responses = self.make_responses()
        self.responses[self.endpoints["remote-a"]] += b" "
        self.assertEqual(self.check()["reason"],
                         "noncanonical-retrieved-archive-response")

    def test_missing_remote_and_oversized_response_denied(self):
        self.responses[self.endpoints["remote-a"]] = b"a" * (mod.MAX_RESPONSE_BYTES + 1)
        self.assertEqual(self.check()["reason"], "invalid-retrieved-archive-response-size")
        self.responses = self.make_responses()
        self.responses.pop(self.endpoints["remote-b"])
        self.assertEqual(self.check()["reason"], "unverified-external-archive-KeyError")

    def test_revoked_duplicate_or_colluding_archive_denied(self):
        self.assertEqual(self.check(revoked_archives={"remote-a"})["reason"],
                         "invalid-or-revoked-external-archive")
        keys = dict(self.keys)
        keys["remote-b"] = keys["remote-a"]
        self.assertEqual(self.check(trusted_archive_keys=keys)["reason"],
                         "untrusted-or-nonindependent-external-archive")
        orgs = dict(self.orgs)
        orgs["remote-b"] = orgs["remote-a"]
        self.assertEqual(self.check(archive_organizations=orgs)["reason"],
                         "untrusted-or-nonindependent-external-archive")

    def test_missing_spki_pin_or_damaged_underlying_history_denied(self):
        pins = dict(self.spki)
        pins["remote-a"] = "invalid"
        self.assertEqual(self.check(expected_spki_pins=pins)["reason"],
                         "untrusted-or-nonindependent-external-archive")
        bad = dict(self.f.args)
        bad["expected_custody_challenge_sha256"] = "f" * 64
        self.assertIn("invalid-archive-custody-",
                      self.check(custody_inputs=bad)["reason"])

    def test_redirect_http_error_and_untrusted_transport_fail_closed(self):
        def redirect(url, pin):
            raise ValueError("non-success-archive-http-status")
        self.assertEqual(self.check(fetcher=redirect)["reason"],
                         "unverified-external-archive-ValueError")
        self.assertEqual(self.check(fetcher=lambda url, pin: None)["reason"],
                         "invalid-retrieved-archive-response-size")
        self.assertEqual(self.check(archive_endpoints={"remote-a": self.endpoints["remote-a"]})[
            "reason"], "invalid-external-archive-freshness-policy")


if __name__ == "__main__":
    unittest.main()
