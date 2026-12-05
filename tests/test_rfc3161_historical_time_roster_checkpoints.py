"""PALACO v3.9 historical time-roster checkpoint witness regression tests."""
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


mod = load("historic_roster_checkpoint_v39",
           "tools/rfc3161_historical_time_roster_checkpoints.py")
fixture = load("historic_roster_fixture_v38",
               "tests/test_rfc3161_time_witness_roster_continuity.py")


def public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentHistoricalTimeRosterCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.TimeWitnessRosterContinuityTests(
            "test_historical_quorum_survives_later_revocation_without_authorization")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"archive-a": public(self.private[0]),
                     "archive-b": public(self.private[1])}
        self.organizations = {"archive-a": "archive-center-a",
                              "archive-b": "archive-center-b"}
        self.previous = "1" * 64
        self.args = self.prepare(dict(self.f.args))

    def prepare(self, roster_inputs, previous=None):
        previous = self.previous if previous is None else previous
        result = mod.roster.verify_time_witness_roster_continuity(**roster_inputs)
        self.assertTrue(result["time_witness_roster_valid"], result["reason"])
        statement = mod._checkpoint_statement(roster_inputs, result, previous)
        signatures = [
            {"witness_id": wid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for wid, private in zip(("archive-a", "archive-b"), self.private)]
        return {"roster_inputs": roster_inputs,
                "previous_checkpoint_sha256": previous,
                "expected_checkpoint_sha256": hashlib.sha256(
                    mod.DOMAIN + statement).hexdigest(),
                "checkpoint_signatures": signatures,
                "checkpoint_witness_keys": dict(self.keys),
                "checkpoint_witness_organizations": dict(self.organizations),
                "revoked_checkpoint_witnesses": set()}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_historical_time_roster_checkpoint(**args)

    def alternative_valid_successor(self):
        """A governance-signed different successor of the same historic roster."""
        altered = self.f.reg._decode(self.f.new_raw)
        altered["revoked_ids"] = ["clock-a", "clock-b"]
        next_raw = self.f.reg._canonical(altered)
        next_digest = hashlib.sha256(self.f.reg.DOMAIN + next_raw).hexdigest()
        stmt = self.f.reg._canonical({
            "schema_version": "2.1.0", "previous_digest": self.f.old_pin,
            "proposed_digest": next_digest,
            "previous_revision": 8, "proposed_revision": 9})
        signatures = [
            {"governor_id": wid, "signature_hex": key.sign(
                self.f.reg.TRANSITION_DOMAIN + stmt).hex()}
            for wid, key in zip(("gov-alpha", "gov-beta"), self.f.gov_keys)]
        changed = dict(self.f.args)
        changed["successor_registry_raw"] = next_raw
        changed["expected_successor_registry_sha256"] = next_digest
        changed["governance_signatures"] = signatures
        return self.prepare(changed)

    def test_valid_independent_historical_checkpoint_always_hold(self):
        result = self.check()
        self.assertTrue(result["historical_time_roster_checkpoint_valid"], result["reason"])
        self.assertEqual(result["checkpoint_witness_count"], 2)
        self.assertEqual(result["historical_roster_revision"], 8)
        self.assertEqual(result["successor_roster_revision"], 9)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_external_checkpoint_pin_and_predecessor_substitution_denied(self):
        self.assertEqual(self.check(expected_checkpoint_sha256="f" * 64)["reason"],
                         "independent-time-roster-checkpoint-pin-mismatch")
        self.assertEqual(self.check(previous_checkpoint_sha256="2" * 64)["reason"],
                         "independent-time-roster-checkpoint-pin-mismatch")

    def test_malformed_quorum_and_revoked_witness_denied(self):
        self.assertEqual(self.check(checkpoint_signatures=[])["reason"],
                         "invalid-historical-checkpoint-evidence-policy")
        self.assertEqual(self.check(revoked_checkpoint_witnesses={"archive-a"})["reason"],
                         "duplicate-or-revoked-checkpoint-witness")

    def test_duplicate_witness_or_reused_key_denied(self):
        repeated = [dict(self.args["checkpoint_signatures"][0])] * 2
        self.assertEqual(self.check(checkpoint_signatures=repeated)["reason"],
                         "duplicate-or-revoked-checkpoint-witness")
        changed = dict(self.keys)
        changed["archive-b"] = changed["archive-a"]
        self.assertEqual(self.check(checkpoint_witness_keys=changed)["reason"],
                         "reused-or-nonindependent-checkpoint-key")

    def test_governor_and_time_witness_key_reuse_denied(self):
        changed = dict(self.keys)
        changed["archive-a"] = self.f.governors["gov-alpha"]
        self.assertEqual(self.check(checkpoint_witness_keys=changed)["reason"],
                         "reused-or-nonindependent-checkpoint-key")
        changed["archive-a"] = self.f.f.keys["clock-a"]
        self.assertEqual(self.check(checkpoint_witness_keys=changed)["reason"],
                         "reused-or-nonindependent-checkpoint-key")

    def test_organization_collusion_and_overlap_denied(self):
        same = dict(self.organizations)
        same["archive-b"] = same["archive-a"]
        self.assertEqual(self.check(checkpoint_witness_organizations=same)["reason"],
                         "insufficient-independent-checkpoint-organizations")
        changed = dict(self.organizations)
        changed["archive-a"] = self.f.gov_orgs["gov-alpha"]
        self.assertEqual(self.check(checkpoint_witness_organizations=changed)["reason"],
                         "checkpoint-witness-governance-organization-overlap")
        changed["archive-a"] = self.f.f.orgs["clock-a"]
        self.assertEqual(self.check(checkpoint_witness_organizations=changed)["reason"],
                         "checkpoint-witness-time-organization-overlap")

    def test_forged_signature_or_invalid_governance_denied(self):
        changed = [dict(x) for x in self.args["checkpoint_signatures"]]
        changed[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(checkpoint_signatures=changed)["reason"],
                         "invalid-historical-checkpoint-signature")
        roster_inputs = dict(self.f.args)
        roster_inputs["revoked_governors"] = {"gov-alpha"}
        self.assertIn("historical-roster-", self.check(roster_inputs=roster_inputs)["reason"])

    def test_two_valid_governed_successors_quarantined_as_fork(self):
        alternative = self.alternative_valid_successor()
        self.assertTrue(mod.verify_historical_time_roster_checkpoint(**alternative)[
            "historical_time_roster_checkpoint_valid"])
        result = mod.inspect_historical_time_roster_checkpoint_fork(
            self.args, alternative)
        self.assertTrue(result["historical_roster_fork_detected"], result["reason"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_identical_successor_and_different_predecessor_not_fork(self):
        self.assertEqual(mod.inspect_historical_time_roster_checkpoint_fork(
            self.args, self.args)["reason"], "same-successor-register-no-roster-fork")
        other = self.prepare(self.f.args, previous="2" * 64)
        self.assertEqual(mod.inspect_historical_time_roster_checkpoint_fork(
            self.args, other)["reason"],
            "different-historical-checkpoint-predecessors")
        self.assertEqual(mod.inspect_historical_time_roster_checkpoint_fork(
            {}, self.args)["reason"], "invalid-competing-historical-checkpoints")


if __name__ == "__main__":
    unittest.main()
