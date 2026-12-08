"""PALACO v4.9 witness succession and signed publication regressions."""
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


mod = load("egress_checkpoint_publication_v49",
           "tools/rfc3161_egress_checkpoint_publication_succession.py")
fixture = load("egress_checkpoint_fixture_v48",
               "tests/test_rfc3161_remote_archive_trust_checkpoints.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class EgressCheckpointPublicationSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentHistoricalArchiveCheckpointTests(
            "test_two_independent_checkpoint_witnesses_always_hold")
        self.f.setUp()
        self.third = Ed25519PrivateKey.generate()
        self.publish_private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.publish_keys = {
            "publisher-a": public(self.publish_private[0]),
            "publisher-b": public(self.publish_private[1])}
        self.publish_orgs = {
            "publisher-a": "publication-external-a",
            "publisher-b": "publication-external-b"}
        self.old = {"schema_version": "4.9.0", "revision": 7,
                    "previous_roster_sha256": "0" * 64,
                    "members": {
                        wid: {"public_key_hex": self.f.keys[wid],
                              "organization_id": self.f.organizations[wid]}
                        for wid in sorted(self.f.keys)},
                    "revoked_ids": []}
        old_raw = mod.registry._canonical(self.old)
        self.old_hash = hashlib.sha256(mod.ROSTER_DOMAIN + old_raw).hexdigest()
        self.proposed = copy.deepcopy(self.old)
        self.proposed["revision"] = 8
        self.proposed["previous_roster_sha256"] = self.old_hash
        self.proposed["revoked_ids"] = ["archive-checkpoint-a"]
        self.proposed["members"]["archive-checkpoint-c"] = {
            "public_key_hex": public(self.third),
            "organization_id": "external-checkpoint-org-c"}
        self.args = self.prepare(self.f.inputs)

    def prepare(self, checkpoint_inputs, new_roster=None, previous=None):
        new_roster = self.proposed if new_roster is None else new_roster
        previous = "d" * 64 if previous is None else previous
        old_raw = mod.registry._canonical(self.old)
        new_raw = mod.registry._canonical(new_roster)
        new_hash = hashlib.sha256(mod.ROSTER_DOMAIN + new_raw).hexdigest()
        transition = mod._transition_statement(
            self.old_hash, new_hash, 7, new_roster["revision"])
        old_signatures = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.TRANSITION_DOMAIN + transition).hex()}
            for wid, private in zip(
                ("archive-checkpoint-a", "archive-checkpoint-b"), self.f.private)]
        proposed_signatures = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.TRANSITION_DOMAIN + transition).hex()}
            for wid, private in (
                ("archive-checkpoint-b", self.f.private[1]),
                ("archive-checkpoint-c", self.third))]
        checked = mod.checkpoint.verify_independent_egress_history_checkpoint(
            **checkpoint_inputs)
        self.assertTrue(checked["independent_egress_checkpoint_valid"], checked["reason"])
        statement = mod.registry._canonical(mod._publication_statement(
            checked, self.old_hash, new_hash, 7, new_roster["revision"],
            previous, hashlib.sha256(mod.TRANSITION_DOMAIN + transition).hexdigest()))
        archive_signatures = [
            {"archive_id": aid, "signature_hex": private.sign(
                mod.PUBLICATION_DOMAIN + statement).hex()}
            for aid, private in zip(("publisher-a", "publisher-b"), self.publish_private)]
        return {
            "checkpoint_inputs": checkpoint_inputs,
            "raw_historical_roster": old_raw,
            "raw_proposed_roster": new_raw,
            "expected_historical_roster_sha256": self.old_hash,
            "expected_proposed_roster_sha256": new_hash,
            "expected_latest_roster_revision": new_roster["revision"],
            "historical_transition_signatures": old_signatures,
            "proposed_transition_signatures": proposed_signatures,
            "previous_publication_sha256": previous,
            "raw_publication_manifest": statement,
            "expected_publication_sha256": hashlib.sha256(
                mod.PUBLICATION_DOMAIN + statement).hexdigest(),
            "publication_signatures": archive_signatures,
            "publication_keys": dict(self.publish_keys),
            "publication_organizations": dict(self.publish_orgs),
            "revoked_publication_archives": set()}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_egress_checkpoint_publication_and_witness_succession(**args)

    def test_signed_historical_and_successor_quorums_plus_publishers_hold(self):
        result = self.check()
        self.assertTrue(result["egress_checkpoint_publication_valid"], result["reason"])
        self.assertEqual(result["historical_roster_revision"], 7)
        self.assertEqual(result["proposed_roster_revision"], 8)
        self.assertEqual(result["publication_archive_count"], 2)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_wrong_roster_pin_or_rollback_revision_denied(self):
        self.assertEqual(self.check(expected_proposed_roster_sha256="f" * 64)["reason"],
                         "independent-witness-roster-pin-mismatch")
        self.assertEqual(self.check(expected_latest_roster_revision=9)["reason"],
                         "witness-roster-rollback-or-revision-gap")

    def test_revocation_resurrection_and_historical_identity_rewrite_denied(self):
        changed = copy.deepcopy(self.proposed)
        changed["revoked_ids"] = []
        changed["members"]["archive-checkpoint-c"]["public_key_hex"] = public(self.third)
        inputs = self.prepare(self.f.inputs, new_roster=changed)
        self.assertEqual(mod.verify_egress_checkpoint_publication_and_witness_succession(
            **inputs)["reason"], "invalid-proposed-roster-succession-quorum")
        changed = copy.deepcopy(self.proposed)
        changed["members"]["archive-checkpoint-a"]["organization_id"] = "fraud-org"
        inputs = self.prepare(self.f.inputs, new_roster=changed)
        self.assertEqual(mod.verify_egress_checkpoint_publication_and_witness_succession(
            **inputs)["reason"], "historical-witness-reassignment-or-revocation-rollback")

    def test_false_or_duplicate_transition_signatures_denied(self):
        forged = [dict(x) for x in self.args["historical_transition_signatures"]]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(historical_transition_signatures=forged)["reason"],
                         "invalid-historical-roster-succession-quorum")
        repeated = [dict(self.args["proposed_transition_signatures"][0])] * 2
        self.assertEqual(self.check(proposed_transition_signatures=repeated)["reason"],
                         "invalid-proposed-roster-succession-quorum")

    def test_checkpoint_roster_substitution_and_old_history_denied(self):
        altered = dict(self.f.inputs)
        altered["witness_organizations"] = dict(self.f.organizations)
        altered["witness_organizations"]["archive-checkpoint-b"] = "fraud-org"
        self.assertEqual(self.check(checkpoint_inputs=altered)["reason"],
                         "historical-checkpoint-roster-substitution")
        altered = dict(self.f.inputs)
        altered["expected_checkpoint_sha256"] = "f" * 64
        self.assertIn("invalid-historical-checkpoint-",
                      self.check(checkpoint_inputs=altered)["reason"])

    def test_publication_pin_and_prior_head_binding_denied(self):
        self.assertEqual(self.check(expected_publication_sha256="f" * 64)["reason"],
                         "independent-egress-publication-pin-mismatch")
        self.assertEqual(self.check(previous_publication_sha256="f" * 64)["reason"],
                         "egress-publication-checkpoint-or-roster-binding-mismatch")
        self.assertEqual(self.check(
            raw_publication_manifest=self.args["raw_publication_manifest"] + b" "
        )["reason"], "noncanonical-egress-publication-manifest")

    def test_revoked_duplicate_or_forged_publication_archives_denied(self):
        self.assertEqual(self.check(revoked_publication_archives={"publisher-a"})["reason"],
                         "duplicate-or-revoked-egress-publication-archive")
        duplicate = [dict(self.args["publication_signatures"][0])] * 2
        self.assertEqual(self.check(publication_signatures=duplicate)["reason"],
                         "duplicate-or-revoked-egress-publication-archive")
        forged = [dict(x) for x in self.args["publication_signatures"]]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(publication_signatures=forged)["reason"],
                         "invalid-egress-publication-archive-signature")

    def test_witness_archive_overlap_or_collusion_denied(self):
        keys = dict(self.publish_keys)
        keys["publisher-a"] = self.f.keys["archive-checkpoint-a"]
        self.assertEqual(self.check(publication_keys=keys)["reason"],
                         "nonindependent-egress-publication-archive")
        orgs = dict(self.publish_orgs)
        orgs["publisher-a"] = orgs["publisher-b"]
        self.assertEqual(self.check(publication_organizations=orgs)["reason"],
                         "insufficient-independent-egress-publication-organizations")

    def test_signed_competing_publications_quarantined_but_same_head_not_fork(self):
        alternate_policy = copy.deepcopy(self.f.f.second_policy)
        alternate_policy["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        alternative = self.prepare(self.f.prepare(self.f.f.make_history(alternate_policy)))
        fork = mod.inspect_historical_egress_publication_split_view(self.args, alternative)
        self.assertTrue(fork["historical_publication_split_view_detected"], fork["reason"])
        self.assertFalse(fork["authorization_granted"])
        self.assertEqual(mod.inspect_historical_egress_publication_split_view(
            self.args, self.args)["reason"],
            "distinct-publication-evidence-no-proven-policy-fork")
        self.assertEqual(mod.inspect_historical_egress_publication_split_view(
            {}, self.args)["reason"], "invalid-competing-historical-egress-publications")


if __name__ == "__main__":
    unittest.main()
