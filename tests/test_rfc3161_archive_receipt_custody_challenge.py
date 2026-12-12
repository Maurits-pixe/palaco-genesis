"""PALACO v4.3 independent receipt custody challenge security tests."""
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


mod = load("receipt_custody_challenge_v43",
           "tools/rfc3161_archive_receipt_custody_challenge.py")
fixture = load("archive_publication_v42_fixture",
               "tests/test_rfc3161_archive_publication_history.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentReceiptCustodyChallengeTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentArchivePublicationHistoryTests(
            "test_two_receipts_for_pinned_chain_pass_with_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"custodian-a": public(self.private[0]),
                     "custodian-b": public(self.private[1])}
        self.orgs = {"custodian-a": "custody-agency-a",
                     "custodian-b": "custody-agency-b"}
        self.nonce = hashlib.sha256(b"independent-custody-request-001").hexdigest()
        self.args = self.prepare(self.f.args)

    def prepare(self, history_inputs, nonce=None):
        nonce = self.nonce if nonce is None else nonce
        verified = mod.history.verify_independent_archive_publication_history(**history_inputs)
        self.assertTrue(verified["archive_publication_history_valid"], verified["reason"])
        statement = mod.registry._canonical(mod._statement(verified, nonce))
        signatures = [
            {"custodian_id": cid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for cid, private in zip(("custodian-a", "custodian-b"), self.private)]
        return {
            "history_inputs": history_inputs,
            "raw_custody_challenge": statement,
            "expected_custody_challenge_sha256": hashlib.sha256(
                mod.DOMAIN + statement).hexdigest(),
            "challenge_nonce_sha256": nonce,
            "custody_signatures": signatures,
            "custodian_keys": dict(self.keys),
            "custodian_organizations": dict(self.orgs),
            "revoked_custodians": set()
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_independent_archive_receipt_custody(**args)

    def test_quorum_for_all_receipt_ordinals_stays_hold(self):
        out = self.check()
        self.assertTrue(out["archive_receipt_custody_valid"], out["reason"])
        self.assertEqual(out["receipt_count"], 2)
        self.assertEqual(out["custodian_organization_count"], 2)
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_nonce_replay_or_missing_external_pin_denied(self):
        self.assertEqual(self.check(challenge_nonce_sha256="f" * 64)["reason"],
                         "custody-challenge-nonce-mismatch")
        self.assertEqual(self.check(expected_custody_challenge_sha256="f" * 64)["reason"],
                         "independent-custody-challenge-pin-mismatch")

    def test_noncanonical_statement_and_receipt_rewrite_denied(self):
        self.assertEqual(self.check(
            raw_custody_challenge=self.args["raw_custody_challenge"] + b" ")["reason"],
            "noncanonical-custody-challenge")
        changed = dict(self.f.args)
        changed["expected_terminal_receipt_sha256"] = "f" * 64
        self.assertIn("archive-history-", self.check(history_inputs=changed)["reason"])

    def test_missing_or_reordered_receipts_denied(self):
        changed = dict(self.f.args)
        changed["entries"] = changed["entries"][:1]
        self.assertIn("archive-history-", self.check(history_inputs=changed)["reason"])
        changed = dict(self.f.args)
        changed["entries"] = list(reversed(changed["entries"]))
        self.assertIn("archive-history-", self.check(history_inputs=changed)["reason"])

    def test_revoked_duplicate_or_untrusted_custodians_denied(self):
        self.assertEqual(self.check(revoked_custodians={"custodian-a"})["reason"],
                         "duplicate-or-revoked-custodian")
        repeated = [dict(self.args["custody_signatures"][0])] * 2
        self.assertEqual(self.check(custody_signatures=repeated)["reason"],
                         "duplicate-or-revoked-custodian")
        self.assertEqual(self.check(custodian_keys={})["reason"],
                         "missing-authenticated-custodian")

    def test_forgery_duplicate_key_and_same_org_denied(self):
        altered = [dict(x) for x in self.args["custody_signatures"]]
        altered[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(custody_signatures=altered)["reason"],
                         "invalid-custody-challenge-signature")
        keys = dict(self.keys)
        keys["custodian-b"] = keys["custodian-a"]
        self.assertEqual(self.check(custodian_keys=keys)["reason"],
                         "reused-or-nonindependent-custodian")
        orgs = dict(self.orgs)
        orgs["custodian-b"] = orgs["custodian-a"]
        self.assertEqual(self.check(custodian_organizations=orgs)["reason"],
                         "insufficient-independent-custodian-organizations")

    def test_cross_role_signer_key_or_organization_denied(self):
        keys = dict(self.keys)
        keys["custodian-a"] = self.f.keys["receipt-a"]
        self.assertEqual(self.check(custodian_keys=keys)["reason"],
                         "reused-or-nonindependent-custodian")
        orgs = dict(self.orgs)
        orgs["custodian-a"] = self.f.f.organizations["publisher-a"]
        self.assertEqual(self.check(custodian_organizations=orgs)["reason"],
                         "reused-or-nonindependent-custodian")

    def test_independently_signed_diverging_histories_quarantined(self):
        alternative = self.f.f.prepare(self.f.f.f.make_history(alternate=True))
        right_history = self.f.prepare([alternative, alternative])
        right = self.prepare(right_history)
        out = mod.inspect_archive_receipt_custody_conflict(self.args, right)
        self.assertTrue(out["custody_publication_conflict_detected"], out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["state"], "quarantined")

    def test_different_nonce_same_history_no_fork(self):
        fresh = self.prepare(self.f.args, nonce=hashlib.sha256(
            b"independent-custody-request-002").hexdigest())
        self.assertEqual(mod.inspect_archive_receipt_custody_conflict(
            self.args, fresh)["reason"], "same-receipts-or-independent-challenge-no-conflict")
        self.assertEqual(mod.inspect_archive_receipt_custody_conflict(
            {}, self.args)["reason"], "invalid-competing-custody-evidence")


if __name__ == "__main__":
    unittest.main()
