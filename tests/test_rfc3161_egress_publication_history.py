"""PALACO v5.0 end-to-end chained witness-roster publication regressions."""
import copy
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("egress_publication_chain_v50",
           "tools/rfc3161_egress_publication_history.py")
fixture = load("egress_publication_v49_fixture",
               "tests/test_rfc3161_egress_checkpoint_publication_succession.py")


class HistoricalEgressPublicationChainTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.EgressCheckpointPublicationSuccessionTests(
            "test_signed_historical_and_successor_quorums_plus_publishers_hold")
        self.f.setUp()
        self.fourth = Ed25519PrivateKey.generate()
        self.second_roster = self.make_successor(self.f.proposed)
        self.args = self.make_history(self.f.args)

    def make_successor(self, old, revoke_b=True):
        successor = copy.deepcopy(old)
        successor["revision"] = old["revision"] + 1
        successor["previous_roster_sha256"] = hashlib.sha256(
            mod.publication.ROSTER_DOMAIN + mod.registry._canonical(old)).hexdigest()
        if revoke_b:
            successor["revoked_ids"] = sorted(set(old["revoked_ids"]) |
                                             {"archive-checkpoint-b"})
        successor["members"]["archive-checkpoint-d"] = {
            "public_key_hex": fixture.public(self.fourth),
            "organization_id": "external-checkpoint-org-d"}
        return successor

    def second_publication(self, first, proposed=None, checkpoint_inputs=None):
        proposed = self.second_roster if proposed is None else proposed
        old = mod.publication._decode_roster(first["raw_proposed_roster"])
        old_sha = first["expected_proposed_roster_sha256"]
        new_raw = mod.registry._canonical(proposed)
        new_sha = hashlib.sha256(mod.publication.ROSTER_DOMAIN + new_raw).hexdigest()
        checkpoint_inputs = copy.deepcopy(
            first["checkpoint_inputs"] if checkpoint_inputs is None else checkpoint_inputs)
        checkpoint_inputs["witness_public_keys"] = {
            wid: data["public_key_hex"] for wid, data in old["members"].items()}
        checkpoint_inputs["witness_organizations"] = {
            wid: data["organization_id"] for wid, data in old["members"].items()}
        checkpoint_inputs["revoked_witnesses"] = set(old["revoked_ids"])
        statement = checkpoint_inputs["raw_checkpoint_manifest"]
        checkpoint_inputs["checkpoint_signatures"] = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.publication.checkpoint.DOMAIN + statement).hex()}
            for wid, private in (
                ("archive-checkpoint-b", self.f.f.private[1]),
                ("archive-checkpoint-c", self.f.third))]
        checked = mod.publication.checkpoint.verify_independent_egress_history_checkpoint(
            **checkpoint_inputs)
        self.assertTrue(checked["independent_egress_checkpoint_valid"], checked["reason"])
        transition = mod.publication._transition_statement(
            old_sha, new_sha, old["revision"], proposed["revision"])
        old_sigs = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.publication.TRANSITION_DOMAIN + transition).hex()}
            for wid, private in (
                ("archive-checkpoint-b", self.f.f.private[1]),
                ("archive-checkpoint-c", self.f.third))]
        new_sigs = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.publication.TRANSITION_DOMAIN + transition).hex()}
            for wid, private in (
                ("archive-checkpoint-c", self.f.third),
                ("archive-checkpoint-d", self.fourth))]
        raw_manifest = mod.registry._canonical(mod.publication._publication_statement(
            checked, old_sha, new_sha, old["revision"], proposed["revision"],
            first["expected_publication_sha256"],
            hashlib.sha256(mod.publication.TRANSITION_DOMAIN + transition).hexdigest()))
        signatures = [
            {"archive_id": aid, "signature_hex": private.sign(
                mod.publication.PUBLICATION_DOMAIN + raw_manifest).hex()}
            for aid, private in zip(
                ("publisher-a", "publisher-b"), self.f.publish_private)]
        return {
            "checkpoint_inputs": checkpoint_inputs,
            "raw_historical_roster": first["raw_proposed_roster"],
            "raw_proposed_roster": new_raw,
            "expected_historical_roster_sha256": old_sha,
            "expected_proposed_roster_sha256": new_sha,
            "expected_latest_roster_revision": proposed["revision"],
            "historical_transition_signatures": old_sigs,
            "proposed_transition_signatures": new_sigs,
            "previous_publication_sha256": first["expected_publication_sha256"],
            "raw_publication_manifest": raw_manifest,
            "expected_publication_sha256": hashlib.sha256(
                mod.publication.PUBLICATION_DOMAIN + raw_manifest).hexdigest(),
            "publication_signatures": signatures,
            "publication_keys": dict(self.f.publish_keys),
            "publication_organizations": dict(self.f.publish_orgs),
            "revoked_publication_archives": set()}

    def make_history(self, first, proposed=None, second_checkpoint=None):
        second = self.second_publication(
            first, proposed=proposed, checkpoint_inputs=second_checkpoint)
        result = mod.publication.verify_egress_checkpoint_publication_and_witness_succession(
            **second)
        self.assertTrue(result["egress_checkpoint_publication_valid"], result["reason"])
        return {
            "publications": [first, second],
            "expected_initial_previous_publication_sha256":
                first["previous_publication_sha256"],
            "expected_genesis_witness_roster_sha256":
                first["expected_historical_roster_sha256"],
            "expected_genesis_policy_sha256":
                result["genesis_policy_sha256"],
            "expected_terminal_publication_sha256":
                second["expected_publication_sha256"],
            "expected_terminal_witness_roster_sha256":
                second["expected_proposed_roster_sha256"],
            "expected_terminal_witness_revision":
                second["expected_latest_roster_revision"],
            "expected_terminal_policy_sha256":
                result["terminal_policy_sha256"]}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_historical_egress_publication_and_witness_chain(**args)

    def test_two_real_consecutive_published_witness_transitions_hold(self):
        result = self.check()
        self.assertTrue(result["egress_publication_history_valid"], result["reason"])
        self.assertEqual(result["publication_count"], 2)
        self.assertEqual(result["terminal_witness_revision"], 9)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_missing_duplicate_or_reordered_publications_denied(self):
        a, b = self.args["publications"]
        self.assertEqual(self.check(publications=[a])["reason"],
                         "invalid-or-unanchored-egress-publication-history")
        self.assertIn("missing-or-rollback-publication-hash-link",
                      self.check(publications=[a, a])["reason"])
        self.assertIn("missing-or-rollback-publication-hash-link",
                      self.check(publications=[b, a])["reason"])

    def test_independent_genesis_and_terminal_rollback_denied(self):
        self.assertIn("missing-or-rollback-publication-hash-link",
                      self.check(expected_initial_previous_publication_sha256="f" * 64)["reason"])
        self.assertEqual(self.check(
            expected_terminal_publication_sha256="f" * 64)["reason"],
            "independently-pinned-egress-publication-terminal-mismatch")
        self.assertEqual(self.check(
            expected_terminal_witness_revision=8)["reason"],
            "independently-pinned-egress-publication-terminal-mismatch")

    def test_witness_roster_hash_link_and_revision_gap_denied(self):
        a, b = self.args["publications"]
        tampered = dict(b)
        tampered["expected_historical_roster_sha256"] = "f" * 64
        self.assertEqual(self.check(publications=[a, tampered])["reason"],
                         "historical-checkpoint-witness-roster-link-broken-1")
        tampered = dict(b)
        tampered["expected_latest_roster_revision"] = 10
        self.assertEqual(self.check(publications=[a, tampered])["reason"],
                         "historical-witness-revision-gap-or-rollback-1")

    def test_forged_witness_or_publication_signature_denied(self):
        a, b = self.args["publications"]
        forged = dict(b)
        signatures = [dict(x) for x in b["publication_signatures"]]
        signatures[0]["signature_hex"] = "0" * 128
        forged["publication_signatures"] = signatures
        self.assertIn("invalid-historical-egress-publication-1-",
                      self.check(publications=[a, forged])["reason"])
        forged = dict(b)
        signatures = [dict(x) for x in b["historical_transition_signatures"]]
        signatures[0]["signature_hex"] = "0" * 128
        forged["historical_transition_signatures"] = signatures
        self.assertIn("invalid-historical-egress-publication-1-",
                      self.check(publications=[a, forged])["reason"])

    def test_revocation_resurrection_and_publication_signer_substitution_denied(self):
        a, b = self.args["publications"]
        altered = dict(b)
        altered["revoked_publication_archives"] = {"publisher-a"}
        self.assertIn("invalid-historical-egress-publication-1-",
                      self.check(publications=[a, altered])["reason"])
        altered = dict(b)
        keys = dict(b["publication_keys"])
        keys["publisher-a"] = self.f.f.keys["archive-checkpoint-a"]
        altered["publication_keys"] = keys
        self.assertEqual(self.check(publications=[a, altered])["reason"],
                         "unapproved-publication-archive-signer-rollover-1")

    def test_signed_conflicting_policy_history_quarantined(self):
        competing = copy.deepcopy(self.f.f.f.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        alternative_checkpoint = self.f.f.prepare(
            self.f.f.f.make_history(competing))
        alternate_first = self.f.prepare(alternative_checkpoint)
        alternate = self.make_history(alternate_first)
        outcome = mod.inspect_historical_egress_publication_chain_split_view(
            self.args, alternate)
        self.assertTrue(outcome["egress_publication_history_fork_detected"],
                        outcome["reason"])
        self.assertFalse(outcome["authorization_granted"])
        self.assertEqual(outcome["state"], "quarantined")

    def test_valid_competing_witness_roster_not_a_policy_fork(self):
        different = copy.deepcopy(self.f.proposed)
        extra = Ed25519PrivateKey.generate()
        different["members"]["archive-checkpoint-extra"] = {
            "public_key_hex": fixture.public(extra),
            "organization_id": "external-checkpoint-extra"}
        first = self.f.prepare(self.f.f.inputs, new_roster=different)
        second_roster = self.make_successor(different)
        alternate = self.make_history(first, proposed=second_roster)
        result = mod.inspect_historical_egress_publication_chain_split_view(
            self.args, alternate)
        self.assertFalse(result["egress_publication_history_fork_detected"])
        self.assertEqual(result["reason"],
                         "competing-valid-witness-roster-succession-pending-review")

    def test_same_history_and_invalid_competing_inputs_not_forks(self):
        self.assertEqual(mod.inspect_historical_egress_publication_chain_split_view(
            self.args, self.args)["reason"],
            "same-egress-publication-history-or-valid-prefix-extension")
        self.assertEqual(mod.inspect_historical_egress_publication_chain_split_view(
            {}, self.args)["reason"], "invalid-competing-egress-publication-chains")
        invalid = dict(self.args)
        invalid["expected_terminal_policy_sha256"] = "f" * 64
        self.assertEqual(mod.inspect_historical_egress_publication_chain_split_view(
            self.args, invalid)["reason"],
            "unverified-competing-egress-publication-chains")


if __name__ == "__main__":
    unittest.main()
