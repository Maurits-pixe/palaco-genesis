"""PALACO v4.8 independent egress history checkpoint and split-view tests."""
import copy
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


mod = load("archive_egress_checkpoints_v48",
           "tools/rfc3161_remote_archive_trust_checkpoints.py")
fixture = load("archive_egress_history_fixture_v47",
               "tests/test_rfc3161_remote_archive_trust_history.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentHistoricalArchiveCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalArchiveEgressTrustChainTests(
            "test_two_successive_signed_transitions_stay_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"archive-checkpoint-a": public(self.private[0]),
                     "archive-checkpoint-b": public(self.private[1])}
        self.organizations = {
            "archive-checkpoint-a": "external-checkpoint-org-a",
            "archive-checkpoint-b": "external-checkpoint-org-b"}
        self.inputs = self.prepare(self.f.args)

    def prepare(self, chain):
        verified = mod.history.verify_historical_archive_egress_roster_chain(**chain)
        self.assertTrue(verified["archive_egress_history_valid"], verified["reason"])
        statement = mod.registry._canonical(mod._manifest(verified, chain))
        signatures = [
            {"witness_id": wid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for wid, private in zip(
                ("archive-checkpoint-a", "archive-checkpoint-b"), self.private)]
        return {
            "history_inputs": chain,
            "raw_checkpoint_manifest": statement,
            "expected_checkpoint_sha256":
                hashlib.sha256(mod.DOMAIN + statement).hexdigest(),
            "checkpoint_signatures": signatures,
            "witness_public_keys": dict(self.keys),
            "witness_organizations": dict(self.organizations),
            "revoked_witnesses": set()
        }

    def check(self, **kw):
        args = dict(self.inputs)
        args.update(kw)
        return mod.verify_independent_egress_history_checkpoint(**args)

    def test_two_independent_checkpoint_witnesses_always_hold(self):
        result = self.check()
        self.assertTrue(result["independent_egress_checkpoint_valid"], result["reason"])
        self.assertEqual(result["transition_count"], 2)
        self.assertEqual(result["terminal_revision"], 19)
        self.assertEqual(result["witness_organization_count"], 2)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_tampered_checkpoint_pin_or_encoding_denied(self):
        self.assertEqual(self.check(expected_checkpoint_sha256="f" * 64)["reason"],
                         "independent-egress-checkpoint-pin-mismatch")
        self.assertEqual(self.check(
            raw_checkpoint_manifest=self.inputs["raw_checkpoint_manifest"] + b" "
        )["reason"], "noncanonical-egress-checkpoint-manifest")

    def test_wrong_terminal_revision_and_genesis_denied(self):
        wrong = dict(self.f.args)
        wrong["expected_terminal_revision"] = 18
        self.assertIn("historical-egress-history-",
                      self.check(history_inputs=wrong)["reason"])
        wrong = dict(self.f.args)
        wrong["expected_genesis_policy_sha256"] = "f" * 64
        self.assertIn("historical-egress-history-",
                      self.check(history_inputs=wrong)["reason"])

    def test_substituted_valid_history_mismatches_signed_manifest(self):
        other = copy.deepcopy(self.f.second_policy)
        other["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        different = self.f.make_history(other)
        self.assertTrue(mod.history.verify_historical_archive_egress_roster_chain(
            **different)["archive_egress_history_valid"])
        self.assertEqual(self.check(history_inputs=different)["reason"],
                         "egress-checkpoint-history-or-evidence-mismatch")

    def test_revoked_duplicate_or_untrusted_witness_denied(self):
        self.assertEqual(self.check(
            revoked_witnesses={"archive-checkpoint-a"})["reason"],
            "duplicate-or-revoked-egress-checkpoint-witness")
        duplicated = [dict(self.inputs["checkpoint_signatures"][0])] * 2
        self.assertEqual(self.check(checkpoint_signatures=duplicated)["reason"],
                         "duplicate-or-revoked-egress-checkpoint-witness")
        self.assertEqual(self.check(witness_public_keys={})["reason"],
                         "untrusted-egress-checkpoint-witness")

    def test_forged_signature_reused_key_and_same_org_denied(self):
        changed = [dict(x) for x in self.inputs["checkpoint_signatures"]]
        changed[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(checkpoint_signatures=changed)["reason"],
                         "invalid-egress-checkpoint-witness-signature")
        keys = dict(self.keys)
        keys["archive-checkpoint-b"] = keys["archive-checkpoint-a"]
        self.assertEqual(self.check(witness_public_keys=keys)["reason"],
                         "nonindependent-egress-checkpoint-witness")
        orgs = dict(self.organizations)
        orgs["archive-checkpoint-b"] = orgs["archive-checkpoint-a"]
        self.assertEqual(self.check(witness_organizations=orgs)["reason"],
                         "insufficient-independent-egress-checkpoint-organizations")

    def test_archive_or_governance_key_and_org_overlap_denied(self):
        keys = dict(self.keys)
        keys["archive-checkpoint-a"] = self.f.f.f.f.keys["remote-a"]
        self.assertEqual(self.check(witness_public_keys=keys)["reason"],
                         "nonindependent-egress-checkpoint-witness")
        orgs = dict(self.organizations)
        orgs["archive-checkpoint-a"] = self.f.f.f.gov_orgs["network-governor-a"]
        self.assertEqual(self.check(witness_organizations=orgs)["reason"],
                         "nonindependent-egress-checkpoint-witness")

    def test_two_independently_signed_divergent_heads_quarantined(self):
        competing = copy.deepcopy(self.f.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        alternative = self.prepare(self.f.make_history(competing))
        result = mod.inspect_independent_egress_history_checkpoint_fork(
            self.inputs, alternative)
        self.assertTrue(result["historical_egress_checkpoint_fork_detected"],
                        result["reason"])
        self.assertEqual(result["state"], "quarantined")
        self.assertFalse(result["authorization_granted"])

    def test_identical_history_and_invalid_competition_not_forks(self):
        self.assertEqual(mod.inspect_independent_egress_history_checkpoint_fork(
            self.inputs, self.inputs)["reason"],
            "same-terminal-egress-policy-no-fork")
        self.assertEqual(mod.inspect_independent_egress_history_checkpoint_fork(
            {}, self.inputs)["reason"], "invalid-competing-egress-checkpoints")
        wrong = dict(self.inputs)
        wrong["expected_checkpoint_sha256"] = "f" * 64
        self.assertEqual(mod.inspect_independent_egress_history_checkpoint_fork(
            self.inputs, wrong)["reason"], "unverified-competing-egress-checkpoints")


if __name__ == "__main__":
    unittest.main()
