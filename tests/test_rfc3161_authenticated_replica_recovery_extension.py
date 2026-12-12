"""v5.6 authentic signed snapshot responses and real signed descendant evidence."""
import base64
import copy
import hashlib
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("authenticated_replica_v56", "tools/rfc3161_authenticated_replica_recovery_extension.py")
fixture = load("replica_fixture_v55", "tests/test_rfc3161_replica_retrieval_recovery_ancestry.py")


class AuthenticatedReplicaExtensionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.ReplicaRetrievalAncestryTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.args = self.f.f.replica_args
        self.endpoints = {
            "replica-a": {"host": "archive-a.example.com", "ipv4": "8.8.8.8", "spki_sha256": "a" * 64},
            "replica-b": {"host": "archive-b.example.com", "ipv4": "9.9.9.9", "spki_sha256": "b" * 64}}
        self.pin = mod._digest(mod.POLICY_DOMAIN, mod._policy(self.args, self.endpoints))

    def response(self, endpoint, nonce, *, wrong_nonce=False, corrupt=False, forged=False):
        rid = next(k for k, v in self.endpoints.items() if v == endpoint)
        private = self.f.f.private[list(self.endpoints).index(rid)]
        claim = mod._claim(rid, self.args, self.pin, "f" * 64 if wrong_nonce else nonce)
        sig = private.sign(mod.DOMAIN + mod.registry._canonical(claim)).hex()
        return mod.registry._canonical({"claim": claim, "signature_hex": "0" * 128 if forged else sig,
            "snapshot_base64": base64.b64encode(self.f.raw + (b" " if corrupt else b"")).decode("ascii")})

    def remote(self, **kw):
        args = dict(replica_inputs=self.args, endpoints=self.endpoints, expected_policy_sha256=self.pin)
        args.update(kw)
        return mod.verify_authenticated_remote_replicas(**args)

    def test_two_fresh_signed_responses_stay_hold(self):
        with patch.object(mod, "_retrieve", side_effect=self.response) as fetch:
            result = self.remote()
        self.assertTrue(result["authenticated_remote_replica_retrieval_valid"], result["reason"])
        self.assertEqual(fetch.call_count, 2)
        self.assertNotEqual(fetch.call_args_list[0].args[1], fetch.call_args_list[1].args[1])
        self.assertFalse(result["remote_storage_proven"])
        self.assertFalse(result["authorization_granted"])

    def test_replay_corruption_and_forgery_denied(self):
        for fault in ("wrong_nonce", "corrupt", "forged"):
            with self.subTest(fault=fault), patch.object(
                    mod, "_retrieve", side_effect=lambda endpoint, nonce: self.response(
                        endpoint, nonce, **{fault: True})):
                self.assertFalse(self.remote()["authenticated_remote_replica_retrieval_valid"])

    def test_unpinned_or_private_endpoint_never_contacts_network(self):
        with patch.object(mod, "_retrieve") as fetch:
            self.assertFalse(self.remote(expected_policy_sha256="f" * 64)[
                "authenticated_remote_replica_retrieval_valid"])
            for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "224.0.0.1"):
                endpoints = copy.deepcopy(self.endpoints)
                endpoints["replica-a"]["ipv4"] = ip
                pin = mod._digest(mod.POLICY_DOMAIN, mod._policy(self.args, endpoints))
                self.assertFalse(self.remote(endpoints=endpoints, expected_policy_sha256=pin)[
                    "authenticated_remote_replica_retrieval_valid"])
            fetch.assert_not_called()

    def test_shared_endpoint_identity_denied_before_network(self):
        endpoints = copy.deepcopy(self.endpoints)
        endpoints["replica-b"]["ipv4"] = endpoints["replica-a"]["ipv4"]
        pin = mod._digest(mod.POLICY_DOMAIN, mod._policy(self.args, endpoints))
        with patch.object(mod, "_retrieve") as fetch:
            self.assertFalse(self.remote(endpoints=endpoints, expected_policy_sha256=pin)[
                "authenticated_remote_replica_retrieval_valid"])
            fetch.assert_not_called()

    def test_unavailable_transport_denied(self):
        with patch.object(mod, "_retrieve", side_effect=OSError("offline")):
            self.assertFalse(self.remote()["authenticated_remote_replica_retrieval_valid"])

    def extended_candidate(self):
        # Actual third v4.9 publication, signed by the active c/d roster.
        incident_fixture = self.f.f.f
        custody_fixture = incident_fixture.f
        chain_fixture = custody_fixture.f.f
        old_history = copy.deepcopy(incident_fixture.left["checkpoint_inputs"]["history_inputs"])
        last = old_history["publications"][-1]
        pub = mod.base.history.publication
        old = pub._decode_roster(last["raw_proposed_roster"])
        new = copy.deepcopy(old)
        new["revision"] += 1
        fifth = Ed25519PrivateKey.generate()
        new["members"]["archive-checkpoint-e"] = {
            "public_key_hex": fifth.public_key().public_bytes_raw().hex(),
            "organization_id": "external-checkpoint-org-e"}
        old_hash = last["expected_proposed_roster_sha256"]
        new["previous_roster_sha256"] = old_hash
        new_raw = mod.registry._canonical(new)
        new_hash = hashlib.sha256(pub.ROSTER_DOMAIN + new_raw).hexdigest()
        active = (("archive-checkpoint-c", chain_fixture.f.third),
                  ("archive-checkpoint-d", chain_fixture.fourth))

        def sign(domain, raw):
            return [{"witness_id": sid, "signature_hex": key.sign(domain + raw).hex()}
                    for sid, key in active]

        checkpoint = copy.deepcopy(last["checkpoint_inputs"])
        checkpoint["witness_public_keys"] = {k: v["public_key_hex"] for k, v in old["members"].items()}
        checkpoint["witness_organizations"] = {k: v["organization_id"] for k, v in old["members"].items()}
        checkpoint["revoked_witnesses"] = set(old["revoked_ids"])
        checkpoint["checkpoint_signatures"] = sign(pub.checkpoint.DOMAIN, checkpoint["raw_checkpoint_manifest"])
        checked = pub.checkpoint.verify_independent_egress_history_checkpoint(**checkpoint)
        self.assertTrue(checked["independent_egress_checkpoint_valid"], checked["reason"])
        transition = pub._transition_statement(old_hash, new_hash, old["revision"], new["revision"])
        manifest = mod.registry._canonical(pub._publication_statement(
            checked, old_hash, new_hash, old["revision"], new["revision"],
            last["expected_publication_sha256"],
            hashlib.sha256(pub.TRANSITION_DOMAIN + transition).hexdigest()))
        third = dict(last, checkpoint_inputs=checkpoint, raw_historical_roster=last["raw_proposed_roster"],
                     raw_proposed_roster=new_raw, expected_historical_roster_sha256=old_hash,
                     expected_proposed_roster_sha256=new_hash, expected_latest_roster_revision=new["revision"],
                     historical_transition_signatures=sign(pub.TRANSITION_DOMAIN, transition),
                     proposed_transition_signatures=sign(pub.TRANSITION_DOMAIN, transition),
                     previous_publication_sha256=last["expected_publication_sha256"],
                     raw_publication_manifest=manifest,
                     expected_publication_sha256=hashlib.sha256(pub.PUBLICATION_DOMAIN + manifest).hexdigest(),
                     publication_signatures=[
                         {"archive_id": sid, "signature_hex": key.sign(pub.PUBLICATION_DOMAIN + manifest).hex()}
                         for sid, key in zip(("publisher-a", "publisher-b"), chain_fixture.f.publish_private)])
        checked = pub.verify_egress_checkpoint_publication_and_witness_succession(**third)
        self.assertTrue(checked["egress_checkpoint_publication_valid"], checked["reason"])
        old_history["publications"].append(third)
        old_history.update(expected_terminal_publication_sha256=third["expected_publication_sha256"],
                           expected_terminal_witness_roster_sha256=new_hash,
                           expected_terminal_witness_revision=new["revision"],
                           expected_terminal_policy_sha256=checked["terminal_policy_sha256"])
        return custody_fixture.prepare(custody_fixture.f.prepare(old_history))

    def extension_args(self, candidate_inputs):
        baseline = self.f.chain_args()
        prior = mod.base.verify_recovery_candidate_ancestry(baseline)
        self.assertTrue(prior["recovery_candidate_ancestry_valid"], prior["reason"])
        candidate = mod.custody.verify_independent_cross_archive_publication_custody(**candidate_inputs)
        self.assertTrue(candidate["publication_custody_freshness_valid"], candidate["reason"])
        private = {sid: Ed25519PrivateKey.generate() for sid in ("extension-a", "extension-b")}
        keys = {sid: key.public_key().public_bytes_raw().hex() for sid, key in private.items()}
        organizations = {sid: sid + "-org" for sid in private}
        pin = mod._digest(mod.REVIEW_DOMAIN, mod._review_policy(keys, organizations, set()))
        nonce = "e" * 64
        raw = mod.registry._canonical(mod._extension_claim(prior, candidate, nonce, pin))
        return dict(baseline_inputs=baseline, candidate_inputs=candidate_inputs, nonce=nonce,
                    reviewer_pin=pin, keys=keys, organizations=organizations, revoked=set(),
                    raw_statement=raw, signatures={
                        sid: key.sign(mod.EXT_DOMAIN + raw).hex() for sid, key in private.items()})

    def test_full_signed_third_publication_descendant_stays_hold(self):
        args = self.extension_args(self.extended_candidate())
        result = mod.verify_signed_recovery_extension(**args)
        self.assertTrue(result["signed_recovery_extension_valid"], result["reason"])
        self.assertEqual(result["added_publication_count"], 1)
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_signed_same_head_and_signed_competing_fork_denied(self):
        for candidate in (self.f.f.f.left, self.f.f.f.right):
            args = self.extension_args(candidate)
            self.assertFalse(mod.verify_signed_recovery_extension(**args)["signed_recovery_extension_valid"])

    def test_extension_nonce_pin_and_signature_substitution_denied(self):
        args = self.extension_args(self.extended_candidate())
        for changes in ({"nonce": "f" * 64}, {"reviewer_pin": "f" * 64},
                        {"signatures": dict(args["signatures"], **{"extension-a": "0" * 128})}):
            self.assertFalse(mod.verify_signed_recovery_extension(**dict(args, **changes))[
                "signed_recovery_extension_valid"])


if __name__ == "__main__":
    unittest.main()
