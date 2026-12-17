"""PALACO v5.1 independent checkpoint quorum and cross-archive view tests."""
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


mod = load("egress_cross_archive_v51",
           "tools/rfc3161_egress_publication_cross_archive_checkpoints.py")
fixture = load("egress_publication_history_fixture_v50",
               "tests/test_rfc3161_egress_publication_history.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentCrossArchivePublicationCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalEgressPublicationChainTests(
            "test_two_real_consecutive_published_witness_transitions_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"audit-center-a": public(self.private[0]),
                     "audit-center-b": public(self.private[1])}
        self.organizations = {"audit-center-a": "audit-oversight-a",
                              "audit-center-b": "audit-oversight-b"}
        self.inputs = self.prepare(self.f.args)

    def prepare(self, chain):
        verified = mod.history.verify_historical_egress_publication_and_witness_chain(
            **chain)
        self.assertTrue(verified["egress_publication_history_valid"],
                        verified["reason"])
        statement = mod.registry._canonical(mod._manifest(verified, chain))
        signatures = [
            {"witness_id": aid, "signature_hex": private.sign(
                mod.DOMAIN + statement).hex()}
            for aid, private in zip(("audit-center-a", "audit-center-b"), self.private)]
        return {
            "history_inputs": chain,
            "raw_checkpoint_manifest": statement,
            "expected_checkpoint_sha256": hashlib.sha256(
                mod.DOMAIN + statement).hexdigest(),
            "checkpoint_signatures": signatures,
            "witness_public_keys": dict(self.keys),
            "witness_organizations": dict(self.organizations),
            "revoked_witnesses": set()}

    def check(self, **kw):
        args = dict(self.inputs)
        args.update(kw)
        return mod.verify_independent_publication_history_checkpoint(**args)

    def test_two_independent_audit_witnesses_verify_full_chain_hold(self):
        result = self.check()
        self.assertTrue(result["independent_publication_history_checkpoint_valid"],
                        result["reason"])
        self.assertEqual(result["publication_count"], 2)
        self.assertEqual(result["terminal_witness_revision"], 9)
        self.assertEqual(result["witness_organization_count"], 2)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_independent_pin_and_canonical_manifest_denied(self):
        self.assertEqual(self.check(expected_checkpoint_sha256="f" * 64)["reason"],
                         "independent-publication-checkpoint-pin-mismatch")
        self.assertEqual(self.check(
            raw_checkpoint_manifest=self.inputs["raw_checkpoint_manifest"] + b" "
        )["reason"], "noncanonical-historical-publication-checkpoint")

    def test_missing_reordered_or_rewritten_publication_denied(self):
        changed = dict(self.f.args)
        changed["publications"] = changed["publications"][:1]
        self.assertIn("invalid-underlying-publication-history-",
                      self.check(history_inputs=changed)["reason"])
        changed = dict(self.f.args)
        changed["publications"] = list(reversed(changed["publications"]))
        self.assertIn("invalid-underlying-publication-history-",
                      self.check(history_inputs=changed)["reason"])

    def test_wrong_genesis_or_terminal_anchor_denied(self):
        changed = dict(self.f.args)
        changed["expected_genesis_policy_sha256"] = "f" * 64
        self.assertIn("invalid-underlying-publication-history-",
                      self.check(history_inputs=changed)["reason"])
        changed = dict(self.f.args)
        changed["expected_terminal_publication_sha256"] = "f" * 64
        self.assertIn("invalid-underlying-publication-history-",
                      self.check(history_inputs=changed)["reason"])

    def test_substituted_separately_valid_history_mismatch(self):
        first = self.f.args["publications"][0]
        changed = self.f.make_history(first)
        self.assertTrue(mod.history.verify_historical_egress_publication_and_witness_chain(
            **changed)["egress_publication_history_valid"])
        # A separately generated package can be identical. Instead use
        # a fully verified alternative witness roster with the same genesis.
        different = copy.deepcopy(self.f.f.proposed)
        extra = Ed25519PrivateKey.generate()
        different["members"]["archive-checkpoint-extra"] = {
            "public_key_hex": public(extra),
            "organization_id": "external-checkpoint-extra"}
        first = self.f.f.prepare(self.f.f.f.inputs, new_roster=different)
        alternate = self.f.make_history(first, proposed=self.f.make_successor(different))
        self.assertEqual(self.check(history_inputs=alternate)["reason"],
                         "historical-publication-checkpoint-evidence-mismatch")

    def test_revoked_duplicate_or_untrusted_audit_witness_denied(self):
        self.assertEqual(self.check(revoked_witnesses={"audit-center-a"})["reason"],
                         "duplicate-or-revoked-publication-checkpoint-witness")
        duplicates = [dict(self.inputs["checkpoint_signatures"][0])] * 2
        self.assertEqual(self.check(checkpoint_signatures=duplicates)["reason"],
                         "duplicate-or-revoked-publication-checkpoint-witness")
        self.assertEqual(self.check(witness_public_keys={})["reason"],
                         "nonindependent-publication-checkpoint-witness")

    def test_forged_signature_collusion_and_role_overlap_denied(self):
        forged = [dict(x) for x in self.inputs["checkpoint_signatures"]]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(checkpoint_signatures=forged)["reason"],
                         "invalid-publication-checkpoint-witness-signature")
        orgs = dict(self.organizations)
        orgs["audit-center-a"] = orgs["audit-center-b"]
        self.assertEqual(self.check(witness_organizations=orgs)["reason"],
                         "insufficient-independent-publication-checkpoint-organizations")
        keys = dict(self.keys)
        keys["audit-center-a"] = self.f.f.publish_keys["publisher-a"]
        self.assertEqual(self.check(witness_public_keys=keys)["reason"],
                         "nonindependent-publication-checkpoint-witness")

    def test_two_valid_independent_archives_with_policy_fork_quarantine(self):
        competing = copy.deepcopy(self.f.f.f.f.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        alternative_checkpoint = self.f.f.f.prepare(
            self.f.f.f.f.make_history(competing))
        alternate_first = self.f.f.prepare(alternative_checkpoint)
        alternate = self.prepare(self.f.make_history(alternate_first))
        result = mod.inspect_cross_archive_publication_checkpoint_consistency(
            self.inputs, alternate)
        self.assertTrue(result["cross_archive_policy_split_view_detected"],
                        result["reason"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_witness_roster_conflict_distinct_from_policy_fork(self):
        different = copy.deepcopy(self.f.f.proposed)
        extra = Ed25519PrivateKey.generate()
        different["members"]["archive-checkpoint-extra"] = {
            "public_key_hex": public(extra), "organization_id": "external-checkpoint-extra"}
        first = self.f.f.prepare(self.f.f.f.inputs, new_roster=different)
        alternate = self.prepare(
            self.f.make_history(first, proposed=self.f.make_successor(different)))
        result = mod.inspect_cross_archive_publication_checkpoint_consistency(
            self.inputs, alternate)
        self.assertTrue(result["cross_archive_witness_conflict_detected"],
                        result["reason"])
        self.assertFalse(result["cross_archive_policy_split_view_detected"])
        self.assertEqual(mod.inspect_cross_archive_publication_checkpoint_consistency(
            self.inputs, self.inputs)["reason"],
            "identical-terminal-publication-no-split")
        self.assertEqual(mod.inspect_cross_archive_publication_checkpoint_consistency(
            {}, self.inputs)["reason"],
            "invalid-competing-publication-checkpoint-evidence")


if __name__ == "__main__":
    unittest.main()
