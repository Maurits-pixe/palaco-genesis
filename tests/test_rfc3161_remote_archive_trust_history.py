"""PALACO v4.7 real two-transition archive trust-history regressions."""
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


mod = load("archive_egress_history_v47",
           "tools/rfc3161_remote_archive_trust_history.py")
fixture = load("archive_egress_v46_fixture",
               "tests/test_rfc3161_remote_archive_trust_succession.py")


class HistoricalArchiveEgressTrustChainTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.RemoteArchiveTrustSuccessionTests(
            "test_signed_archive_key_spki_and_ip_rotation_stays_hold")
        self.f.setUp()
        self.second_policy = copy.deepcopy(self.f.latest_policy)
        self.second_policy["archive_ip_allowlists"]["remote-b"] = ["9.9.9.9"]
        self.args = self.make_history(self.second_policy)

    def second_transition(self, proposed, previous=None, old=None,
                          old_private=None, new_private=None):
        old = self.f.latest_policy if old is None else old
        prev = self.f.args["expected_transition_sha256"] if previous is None else previous
        old_trust = self.f.f.make_trust(old)
        new_trust = self.f.f.make_trust(proposed)
        statement = mod.registry._canonical(mod.succession._statement(
            old_trust["expected_trust_policy_sha256"],
            new_trust["expected_trust_policy_sha256"], 18, prev))
        signatures = [
            {"governor_id": gid, "signature_hex": private.sign(
                mod.succession.DOMAIN + statement).hex()}
            for gid, private in zip(
                ("network-governor-a", "network-governor-b"),
                self.f.f.private)]
        rotation_proofs = []
        for aid, old_key in old["archive_signing_keys"].items():
            if old_key != proposed["archive_signing_keys"][aid]:
                message = mod.succession.ROTATION_DOMAIN + statement + aid.encode("ascii")
                rotation_proofs.append({
                    "archive_id": aid,
                    "old_signature_hex": old_private.sign(message).hex(),
                    "new_signature_hex": new_private.sign(message).hex()})
        return {
            "historical_trust_inputs": old_trust,
            "proposed_trust_inputs": new_trust,
            "raw_transition": statement,
            "expected_transition_sha256": hashlib.sha256(
                mod.succession.DOMAIN + statement).hexdigest(),
            "previous_transition_sha256": prev,
            "historical_revision": 18, "expected_latest_revision": 19,
            "expected_latest_policy_sha256":
                new_trust["expected_trust_policy_sha256"],
            "transition_signatures": signatures,
            "archive_rotation_proofs": rotation_proofs}

    def make_history(self, proposed, previous=None,
                     old=None, old_private=None, new_private=None):
        second = self.second_transition(
            proposed, previous=previous, old=old,
            old_private=old_private, new_private=new_private)
        return {
            "transitions": [self.f.args, second],
            "expected_initial_previous_transition_sha256": self.f.previous,
            "expected_genesis_policy_sha256":
                self.f.args["historical_trust_inputs"]["expected_trust_policy_sha256"],
            "expected_terminal_transition_sha256":
                second["expected_transition_sha256"],
            "expected_terminal_policy_sha256":
                second["expected_latest_policy_sha256"],
            "expected_terminal_revision": 19}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_historical_archive_egress_roster_chain(**args)

    def test_two_successive_signed_transitions_stay_hold(self):
        result = self.check()
        self.assertTrue(result["archive_egress_history_valid"], result["reason"])
        self.assertEqual(result["transition_count"], 2)
        self.assertEqual(result["terminal_revision"], 19)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_missing_or_repeated_history_link_denied(self):
        self.assertEqual(self.check(transitions=[self.f.args])["reason"],
                         "invalid-or-unanchored-egress-history")
        self.assertIn("egress-transition-hash-link-broken",
                      self.check(transitions=[self.f.args, self.f.args])["reason"])

    def test_wrong_predecessor_genesis_and_terminal_pin_denied(self):
        self.assertIn("egress-transition-hash-link-broken",
                      self.check(expected_initial_previous_transition_sha256="f" * 64)["reason"])
        self.assertEqual(self.check(expected_genesis_policy_sha256="f" * 64)["reason"],
                         "independent-egress-genesis-policy-mismatch")
        self.assertEqual(self.check(expected_terminal_policy_sha256="f" * 64)["reason"],
                         "independent-terminal-egress-history-anchor-mismatch")

    def test_revision_gap_and_policy_digest_substitution_denied(self):
        records = [dict(x) for x in self.args["transitions"]]
        records[1]["historical_revision"] = 20
        self.assertIn("egress-policy-revision-gap-or-rollback",
                      self.check(transitions=records)["reason"])
        records = [dict(x) for x in self.args["transitions"]]
        old = dict(records[1]["historical_trust_inputs"])
        old["expected_trust_policy_sha256"] = "f" * 64
        records[1]["historical_trust_inputs"] = old
        self.assertEqual(self.check(transitions=records)["reason"],
                         "egress-policy-successor-link-broken-1")

    def test_forged_transition_or_revocation_rollback_denied(self):
        records = [dict(x) for x in self.args["transitions"]]
        sigs = [dict(x) for x in records[1]["transition_signatures"]]
        sigs[0]["signature_hex"] = "0" * 128
        records[1]["transition_signatures"] = sigs
        self.assertIn("invalid-governed-egress-transition-1-",
                      self.check(transitions=records)["reason"])
        old = copy.deepcopy(self.f.latest_policy)
        old["revoked_archives"] = ["remote-a"]
        second = self.second_transition(
            self.second_policy, old=old)
        self.assertEqual(mod.succession.verify_archive_egress_trust_succession(
            **second)["reason"], "archive-revocation-rollback")

    def test_retired_key_resurrection_even_with_valid_dual_proof_denied(self):
        proposed = copy.deepcopy(self.second_policy)
        # Reuse the pre-v4.6 archive-a key. Both keys really sign.
        proposed["archive_signing_keys"]["remote-a"] = (
            self.f.f.f.keys["remote-a"])
        history = self.make_history(
            proposed, old_private=self.f.new_archive_private,
            new_private=self.f.f.f.private[0])
        self.assertTrue(mod.succession.verify_archive_egress_trust_succession(
            **history["transitions"][1])["archive_egress_succession_valid"])
        self.assertEqual(mod.verify_historical_archive_egress_roster_chain(
            **history)["reason"], "retired-archive-key-resurrected-1")

    def test_reassignment_to_another_archive_identity_denied(self):
        # Even if the new policy is governance-signed, the chain rejects
        # duplicate keys across archive identities.
        proposed = copy.deepcopy(self.second_policy)
        proposed["archive_signing_keys"]["remote-b"] = proposed[
            "archive_signing_keys"]["remote-a"]
        second = self.second_transition(
            proposed, old_private=self.f.f.f.private[1],
            new_private=self.f.new_archive_private)
        self.assertTrue(mod.succession.verify_archive_egress_trust_succession(
            **second)["archive_egress_succession_valid"])
        history = {**self.args, "transitions": [self.f.args, second],
                   "expected_terminal_transition_sha256": second["expected_transition_sha256"],
                   "expected_terminal_policy_sha256": second["expected_latest_policy_sha256"]}
        self.assertEqual(mod.verify_historical_archive_egress_roster_chain(
            **history)["reason"], "archive-key-reassigned-between-identities-1")

    def test_two_valid_governed_histories_fork_quarantined(self):
        competing = copy.deepcopy(self.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        right = self.make_history(competing)
        result = mod.inspect_historical_archive_egress_chain_fork(
            self.args, right)
        self.assertTrue(result["archive_egress_history_fork_detected"], result["reason"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_identical_histories_and_unverified_ones_not_fork(self):
        self.assertEqual(mod.inspect_historical_archive_egress_chain_fork(
            self.args, self.args)["reason"],
            "same-egress-history-or-legitimate-prefix-extension")
        self.assertEqual(mod.inspect_historical_archive_egress_chain_fork(
            {}, self.args)["reason"], "invalid-competing-historical-egress-chains")
        wrong = dict(self.args)
        wrong["expected_terminal_revision"] = 18
        self.assertEqual(mod.inspect_historical_archive_egress_chain_fork(
            self.args, wrong)["reason"],
            "unverified-competing-historical-egress-chains")


if __name__ == "__main__":
    unittest.main()
