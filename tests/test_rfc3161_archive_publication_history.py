"""PALACO v4.2 signed multi-receipt publication chain and rollback tests."""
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


mod = load("archive_publication_history_v42",
           "tools/rfc3161_archive_publication_history.py")
fixture = load("checkpoint_publication_fixture_v41",
               "tests/test_rfc3161_checkpoint_chain_publication_attestation.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentArchivePublicationHistoryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.CheckpointChainPublicationAttestationTests(
            "test_exact_published_chain_attested_without_authorization")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"receipt-a": public(self.private[0]),
                     "receipt-b": public(self.private[1])}
        self.orgs = {"receipt-a": "custodian-receipt-a",
                     "receipt-b": "custodian-receipt-b"}
        self.first_previous = "7" * 64
        self.args = self.prepare([self.f.args, self.f.args])

    def prepare(self, publications, start=12, predecessor=None):
        predecessor = self.first_previous if predecessor is None else predecessor
        records = []
        for i, pub in enumerate(publications):
            verified = mod.publication.verify_independent_checkpoint_chain_publication(**pub)
            self.assertTrue(verified["checkpoint_chain_publication_valid"], verified["reason"])
            statement = mod.registry._canonical(
                mod._receipt_statement(verified, pub, start + i, predecessor))
            sigs = [{"archive_id": archive, "signature_hex": private.sign(
                mod.DOMAIN + statement).hex()}
                for archive, private in zip(("receipt-a", "receipt-b"), self.private)]
            pin = hashlib.sha256(mod.DOMAIN + statement).hexdigest()
            records.append({
                "publication_inputs": pub,
                "raw_receipt": statement,
                "expected_receipt_sha256": pin,
                "receipt_signatures": sigs})
            predecessor = pin
        return {
            "entries": records, "initial_publication_sequence": start,
            "expected_initial_previous_receipt_sha256": self.first_previous,
            "expected_genesis_roster_sha256":
                verified["genesis_roster_sha256"],
            "expected_terminal_receipt_sha256": predecessor,
            "receipt_archive_keys": dict(self.keys),
            "receipt_archive_organizations": dict(self.orgs),
            "revoked_receipt_archives": set()
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_independent_archive_publication_history(**args)

    def test_two_receipts_for_pinned_chain_pass_with_hold(self):
        result = self.check()
        self.assertTrue(result["archive_publication_history_valid"], result["reason"])
        self.assertEqual(result["receipt_count"], 2)
        self.assertEqual(result["terminal_roster_revision"], 10)
        self.assertEqual([x["publication_sequence"]
                          for x in result["verified_receipts"]], [12, 13])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_omitted_or_reordered_receipts_denied(self):
        self.assertEqual(self.check(entries=self.args["entries"][:1])["reason"],
                         "invalid-or-unanchored-publication-history-policy")
        reverse = list(reversed(self.args["entries"]))
        self.assertIn("publication-history-link-or-sequence-rollback",
                      self.check(entries=reverse)["reason"])

    def test_prev_hash_and_start_sequence_rollback_denied(self):
        self.assertIn("publication-history-link-or-sequence-rollback",
                      self.check(expected_initial_previous_receipt_sha256="f" * 64)["reason"])
        self.assertIn("publication-history-link-or-sequence-rollback",
                      self.check(initial_publication_sequence=11)["reason"])

    def test_terminal_rollback_or_invalid_receipt_pin_denied(self):
        self.assertEqual(self.check(expected_terminal_receipt_sha256="f" * 64)["reason"],
                         "independent-terminal-publication-receipt-pin-mismatch")
        changed = [dict(x) for x in self.args["entries"]]
        changed[1]["expected_receipt_sha256"] = "f" * 64
        self.assertIn("independent-publication-history-receipt-pin-mismatch",
                      self.check(entries=changed)["reason"])

    def test_tampered_manifest_and_noncanonical_receipt_denied(self):
        bad = [dict(x) for x in self.args["entries"]]
        bad[1]["raw_receipt"] += b" "
        self.assertIn("noncanonical-publication-history-receipt",
                      self.check(entries=bad)["reason"])
        bad = [dict(x) for x in self.args["entries"]]
        pub = dict(bad[1]["publication_inputs"])
        pub["expected_publication_manifest_sha256"] = "f" * 64
        bad[1]["publication_inputs"] = pub
        self.assertIn("invalid-published-history-", self.check(entries=bad)["reason"])

    def test_revoked_duplicate_or_untrusted_archive_denied(self):
        self.assertIn("duplicate-or-revoked-receipt-archive",
                      self.check(revoked_receipt_archives={"receipt-a"})["reason"])
        bad = [dict(x) for x in self.args["entries"]]
        bad[0]["receipt_signatures"] = [dict(bad[0]["receipt_signatures"][0])] * 2
        self.assertIn("duplicate-or-revoked-receipt-archive",
                      self.check(entries=bad)["reason"])
        self.assertIn("missing-authenticated-receipt-archive",
                      self.check(receipt_archive_keys={})["reason"])

    def test_forged_signature_or_colluding_archive_denied(self):
        bad = [dict(x) for x in self.args["entries"]]
        sigs = [dict(x) for x in bad[0]["receipt_signatures"]]
        sigs[0]["signature_hex"] = "0" * 128
        bad[0]["receipt_signatures"] = sigs
        self.assertIn("invalid-publication-history-signature",
                      self.check(entries=bad)["reason"])
        self.assertIn("insufficient-independent-receipt-archives",
                      self.check(receipt_archive_organizations={
                          "receipt-a": "same", "receipt-b": "same"})["reason"])
        orgs = dict(self.orgs)
        orgs["receipt-a"] = self.f.organizations["publisher-a"]
        self.assertIn("reused-or-nonindependent-receipt-archive",
                      self.check(receipt_archive_organizations=orgs)["reason"])

    def test_two_independent_valid_conflicting_publication_histories_quarantined(self):
        alternative = self.f.prepare(self.f.f.make_history(alternate=True))
        right = self.prepare([alternative, alternative])
        outcome = mod.inspect_independent_archive_publication_history_split_view(
            self.args, right)
        self.assertTrue(outcome["archive_publication_split_view_detected"],
                        outcome["reason"])
        self.assertFalse(outcome["authorization_granted"])
        self.assertEqual(outcome["state"], "quarantined")

    def test_same_history_and_unrelated_genesis_not_false_fork(self):
        self.assertEqual(mod.inspect_independent_archive_publication_history_split_view(
            self.args, self.args)["reason"],
            "same-history-or-valid-prefix-republication")
        self.assertEqual(mod.inspect_independent_archive_publication_history_split_view(
            {}, self.args)["reason"], "invalid-competing-publication-history")
        self.assertEqual(self.check(expected_genesis_roster_sha256="f" * 64)["reason"],
                         "publication-history-genesis-substitution-0")


if __name__ == "__main__":
    unittest.main()
