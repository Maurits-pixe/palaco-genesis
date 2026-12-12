"""PALACO v4.1 independent checkpoint-chain archive publication tests."""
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


mod = load("checkpoint_publication_v41",
           "tools/rfc3161_checkpoint_chain_publication_attestation.py")
fixture = load("checkpoint_chain_fixture_v40",
               "tests/test_rfc3161_historical_time_roster_checkpoint_chain.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class CheckpointChainPublicationAttestationTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalTimeRosterCheckpointChainTests(
            "test_two_successive_governed_checkpoints_remain_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"publisher-a": public(self.private[0]),
                     "publisher-b": public(self.private[1])}
        self.organizations = {"publisher-a": "institution-publisher-a",
                              "publisher-b": "institution-publisher-b"}
        self.args = self.prepare(self.f.args)

    def prepare(self, chain_inputs):
        verified = mod.chain.verify_historical_time_roster_checkpoint_chain(**chain_inputs)
        self.assertTrue(verified["time_roster_checkpoint_chain_valid"], verified["reason"])
        statement = mod.registry._canonical(mod._manifest(verified))
        signatures = [
            {"archive_id": wid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for wid, private in zip(("publisher-a", "publisher-b"), self.private)]
        return {
            "chain_inputs": chain_inputs,
            "raw_publication_manifest": statement,
            "expected_publication_manifest_sha256": hashlib.sha256(
                mod.DOMAIN + statement).hexdigest(),
            "publication_signatures": signatures,
            "trusted_publication_keys": dict(self.keys),
            "publication_organizations": dict(self.organizations),
            "revoked_publication_archives": set()
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_independent_checkpoint_chain_publication(**args)

    def test_exact_published_chain_attested_without_authorization(self):
        result = self.check()
        self.assertTrue(result["checkpoint_chain_publication_valid"], result["reason"])
        self.assertEqual(result["checkpoint_count"], 2)
        self.assertEqual(result["terminal_roster_revision"], 10)
        self.assertEqual(result["archive_count"], 2)
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_external_manifest_pin_and_canonical_encoding(self):
        self.assertEqual(self.check(expected_publication_manifest_sha256="f" * 64)["reason"],
                         "independent-publication-manifest-pin-mismatch")
        self.assertEqual(self.check(
            raw_publication_manifest=self.args["raw_publication_manifest"] + b" ")["reason"],
            "noncanonical-checkpoint-publication-manifest")

    def test_tampered_chain_terminal_and_missing_checkpoint_denied(self):
        broken = dict(self.f.args)
        broken["expected_terminal_checkpoint_sha256"] = "f" * 64
        self.assertIn("historical-checkpoint-chain-", self.check(chain_inputs=broken)["reason"])
        broken = dict(self.f.args)
        broken["checkpoints"] = broken["checkpoints"][:1]
        self.assertFalse(self.check(chain_inputs=broken)["checkpoint_chain_publication_valid"])

    def test_mismatched_valid_chain_attestation_denied(self):
        alternate = self.f.make_history(alternate=True)
        self.assertEqual(self.check(chain_inputs=alternate)["reason"],
                         "checkpoint-publication-chain-mismatch")

    def test_revoked_duplicate_or_untrusted_archive_denied(self):
        self.assertEqual(self.check(revoked_publication_archives={"publisher-a"})["reason"],
                         "duplicate-or-revoked-publication-archive")
        duplicate = [dict(self.args["publication_signatures"][0])] * 2
        self.assertEqual(self.check(publication_signatures=duplicate)["reason"],
                         "duplicate-or-revoked-publication-archive")
        self.assertEqual(self.check(trusted_publication_keys={})["reason"],
                         "missing-authenticated-publication-archive")

    def test_fake_signature_and_repeated_key_denied(self):
        entries = [dict(x) for x in self.args["publication_signatures"]]
        entries[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(publication_signatures=entries)["reason"],
                         "invalid-publication-archive-signature")
        keys = dict(self.keys)
        keys["publisher-b"] = keys["publisher-a"]
        self.assertEqual(self.check(trusted_publication_keys=keys)["reason"],
                         "nonindependent-publication-archive")

    def test_colluding_organizations_and_checkpoint_key_reuse_denied(self):
        orgs = dict(self.organizations)
        orgs["publisher-b"] = orgs["publisher-a"]
        self.assertEqual(self.check(publication_organizations=orgs)["reason"],
                         "insufficient-independent-publication-organizations")
        orgs = dict(self.organizations)
        orgs["publisher-a"] = self.f.f.organizations["archive-a"]
        self.assertEqual(self.check(publication_organizations=orgs)["reason"],
                         "nonindependent-publication-archive")
        keys = dict(self.keys)
        keys["publisher-a"] = self.f.f.keys["archive-a"]
        self.assertEqual(self.check(trusted_publication_keys=keys)["reason"],
                         "nonindependent-publication-archive")

    def test_independently_published_conflicting_roster_fork_quarantined(self):
        right = self.prepare(self.f.make_history(alternate=True))
        out = mod.inspect_independent_checkpoint_chain_publication_split_view(
            self.args, right)
        self.assertTrue(out["publication_split_view_detected"], out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["state"], "quarantined")

    def test_identical_head_no_fork_and_bad_competing_evidence_denied(self):
        self.assertEqual(mod.inspect_independent_checkpoint_chain_publication_split_view(
            self.args, self.args)["reason"], "same-terminal-roster-no-split")
        self.assertEqual(mod.inspect_independent_checkpoint_chain_publication_split_view(
            {}, self.args)["reason"], "invalid-competing-publication-evidence")
        self.assertEqual(self.check(publication_signatures=[])["reason"],
                         "invalid-independent-checkpoint-publication-policy")


if __name__ == "__main__":
    unittest.main()
