"""PALACO v4.0 actual two-transition checkpoint-chain regression tests."""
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


mod = load("historic_roster_chain_v40",
           "tools/rfc3161_historical_time_roster_checkpoint_chain.py")
fixture = load("historic_roster_checkpoint_fixture_v39",
               "tests/test_rfc3161_historical_time_roster_checkpoints.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class HistoricalTimeRosterCheckpointChainTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentHistoricalTimeRosterCheckpointTests(
            "test_valid_independent_historical_checkpoint_always_hold")
        self.f.setUp()
        self.c_key = Ed25519PrivateKey.generate()
        self.d_key = Ed25519PrivateKey.generate()
        self.z_key = Ed25519PrivateKey.generate()
        self.args = self.make_history()

    def governance(self, old_pin, new_pin, old_rev, new_rev):
        stmt = mod.registry._canonical({
            "schema_version": "2.1.0", "previous_digest": old_pin,
            "proposed_digest": new_pin, "previous_revision": old_rev,
            "proposed_revision": new_rev})
        return [
            {"governor_id": wid,
             "signature_hex": private.sign(mod.registry.TRANSITION_DOMAIN + stmt).hex()}
            for wid, private in zip(("gov-alpha", "gov-beta"), self.f.f.gov_keys)]

    def make_history(self, alternate=False):
        root = self.f.f
        historic = mod.registry._decode(root.old_raw)
        v9 = {"schema_version": "2.1.0", "revision": 9,
              "previous_digest": root.old_pin,
              "members": dict(historic["members"]),
              "revoked_ids": ["clock-a"]}
        v9["members"]["clock-c"] = {
            "key_hex": public(self.c_key), "organization": "observatory-c"}
        if alternate:
            v9["members"]["clock-z"] = {
                "key_hex": public(self.z_key), "organization": "observatory-z"}
        raw9 = mod.registry._canonical(v9)
        pin9 = hashlib.sha256(mod.registry.DOMAIN + raw9).hexdigest()
        first = dict(root.args)
        first.update({
            "successor_registry_raw": raw9,
            "expected_successor_registry_sha256": pin9,
            "governance_signatures": self.governance(root.old_pin, pin9, 8, 9)})
        cp1 = self.f.prepare(first)
        self.assertTrue(mod.checkpoint.verify_historical_time_roster_checkpoint(**cp1)[
            "historical_time_roster_checkpoint_valid"])

        # Next observation is signed only by witnesses authorized at v9.
        policy_inputs = root.f.f.inputs
        window = mod.checkpoint.roster.window
        review = window.policy.verify_independent_tsa_time_policy(**policy_inputs)
        self.assertTrue(review["tsa_time_policy_review_valid"], review["reason"])
        statement = mod.registry._canonical(window._statement(policy_inputs, review))
        window_sig = [
            {"witness_id": wid, "signature_hex": private.sign(window.DOMAIN + statement).hex()}
            for wid, private in (("clock-b", root.f.private[1]),
                                 ("clock-c", self.c_key))]
        window_inputs = {
            "policy_inputs": policy_inputs,
            "raw_window_statement": statement,
            "expected_statement_sha256": hashlib.sha256(
                window.DOMAIN + statement).hexdigest(),
            "witness_signatures": window_sig,
            "trusted_witness_keys": {wid: data["key_hex"]
                                     for wid, data in v9["members"].items()},
            "witness_organizations": {wid: data["organization"]
                                      for wid, data in v9["members"].items()},
            "revoked_witnesses": {"clock-a"}
        }
        v10 = {"schema_version": "2.1.0", "revision": 10,
               "previous_digest": pin9, "members": dict(v9["members"]),
               "revoked_ids": ["clock-a"]}
        v10["members"]["clock-d"] = {
            "key_hex": public(self.d_key), "organization": "observatory-d"}
        raw10 = mod.registry._canonical(v10)
        pin10 = hashlib.sha256(mod.registry.DOMAIN + raw10).hexdigest()
        binding = mod.checkpoint.roster._binding(
            window_inputs["expected_statement_sha256"], pin9, 9)
        binding_signatures = [
            {"witness_id": wid, "signature_hex": private.sign(
                mod.checkpoint.roster.DOMAIN + binding).hex()}
            for wid, private in (("clock-b", root.f.private[1]),
                                 ("clock-c", self.c_key))]
        second = dict(first)
        second.update({
            "window_inputs": window_inputs,
            "historical_registry_raw": raw9,
            "successor_registry_raw": raw10,
            "expected_historical_registry_sha256": pin9,
            "expected_successor_registry_sha256": pin10,
            "governance_signatures": self.governance(pin9, pin10, 9, 10),
            "roster_binding_signatures": binding_signatures,
            "expected_roster_binding_sha256": hashlib.sha256(
                mod.checkpoint.roster.DOMAIN + binding).hexdigest()})
        cp2 = self.f.prepare(second, previous=cp1["expected_checkpoint_sha256"])
        self.assertTrue(mod.checkpoint.verify_historical_time_roster_checkpoint(**cp2)[
            "historical_time_roster_checkpoint_valid"])
        return {
            "checkpoints": [cp1, cp2],
            "expected_initial_previous_checkpoint_sha256": self.f.previous,
            "expected_genesis_roster_sha256": root.old_pin,
            "expected_terminal_checkpoint_sha256": cp2["expected_checkpoint_sha256"]
        }

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_historical_time_roster_checkpoint_chain(**args)

    def test_two_successive_governed_checkpoints_remain_hold(self):
        result = self.check()
        self.assertTrue(result["time_roster_checkpoint_chain_valid"], result["reason"])
        self.assertEqual(result["checkpoint_count"], 2)
        self.assertEqual(result["terminal_roster_revision"], 10)
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_missing_checkpoint_or_repeated_checkpoint_denied(self):
        self.assertEqual(self.check(checkpoints=[self.args["checkpoints"][1]])["reason"],
                         "invalid-or-unanchored-historical-checkpoint-chain")
        cp = self.args["checkpoints"]
        self.assertIn("checkpoint-hash-link-broken", self.check(
            checkpoints=[cp[0], cp[0]])["reason"])

    def test_wrong_checkpoint_link_or_independent_genesis_denied(self):
        cps = [dict(x) for x in self.args["checkpoints"]]
        cps[1]["previous_checkpoint_sha256"] = "f" * 64
        self.assertIn("checkpoint-hash-link-broken", self.check(checkpoints=cps)["reason"])
        self.assertIn("historical-register-link-broken", self.check(
            expected_genesis_roster_sha256="f" * 64)["reason"])

    def test_independent_terminal_anchor_rollback_denied(self):
        self.assertEqual(self.check(
            expected_terminal_checkpoint_sha256="f" * 64)["reason"],
            "independent-terminal-checkpoint-pin-mismatch")

    def test_historical_registry_or_revision_gap_denied(self):
        cps = [dict(x) for x in self.args["checkpoints"]]
        cp2 = dict(cps[1])
        inp = dict(cp2["roster_inputs"])
        inp["expected_historical_registry_sha256"] = "f" * 64
        cp2["roster_inputs"] = inp
        cps[1] = cp2
        self.assertIn("historical-register-link-broken", self.check(
            checkpoints=cps)["reason"])

    def test_forged_signature_or_governance_revocation_denied(self):
        cps = [dict(x) for x in self.args["checkpoints"]]
        cp2 = dict(cps[1])
        sigs = [dict(e) for e in cp2["checkpoint_signatures"]]
        sigs[0]["signature_hex"] = "0" * 128
        cp2["checkpoint_signatures"] = sigs
        cps[1] = cp2
        self.assertIn("invalid-checkpoint-1-", self.check(checkpoints=cps)["reason"])

    def test_signing_key_and_org_rollover_without_policy_denied(self):
        cps = [dict(x) for x in self.args["checkpoints"]]
        cp2 = dict(cps[1])
        orgs = dict(cp2["checkpoint_witness_organizations"])
        orgs["archive-b"] = "unapproved-org"
        cp2["checkpoint_witness_organizations"] = orgs
        cps[1] = cp2
        self.assertEqual(self.check(checkpoints=cps)["reason"],
                         "unapproved-chain-signer-trust-rollover-1")

    def test_competing_governed_register_histories_detected(self):
        alternate = self.make_history(alternate=True)
        result = mod.inspect_historical_time_roster_chain_fork(self.args, alternate)
        self.assertTrue(result["historical_chain_fork_detected"], result["reason"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_same_history_and_unrelated_genesis_not_false_fork(self):
        self.assertEqual(mod.inspect_historical_time_roster_chain_fork(
            self.args, self.args)["reason"], "same-history-or-legitimate-prefix-extension")
        other = dict(self.args)
        other["expected_genesis_roster_sha256"] = "f" * 64
        self.assertEqual(mod.inspect_historical_time_roster_chain_fork(
            self.args, other)["reason"], "unverified-competing-checkpoint-chains")


if __name__ == "__main__":
    unittest.main()
