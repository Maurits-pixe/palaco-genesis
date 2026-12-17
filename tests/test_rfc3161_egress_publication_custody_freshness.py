"""PALACO v5.2 signed custody, freshness and conflict-evidence regressions."""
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


mod = load("publication_custody_freshness_v52",
           "tools/rfc3161_egress_publication_custody_freshness.py")
fixture = load("publication_checkpoint_fixture_v51",
               "tests/test_rfc3161_egress_publication_cross_archive_checkpoints.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class CrossArchivePublicationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentCrossArchivePublicationCheckpointTests(
            "test_two_independent_audit_witnesses_verify_full_chain_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"custodian-a": public(self.private[0]),
                     "custodian-b": public(self.private[1])}
        self.orgs = {"custodian-a": "custodian-independent-a",
                     "custodian-b": "custodian-independent-b"}
        self.now = 1797000000
        self.nonce = hashlib.sha256(b"out-of-band-audit-request-v5.2").hexdigest()
        self.args = self.prepare(self.f.inputs)

    def prepare(self, checkpoint_inputs, observed=None, nonce=None):
        observed = self.now - 120 if observed is None else observed
        nonce = self.nonce if nonce is None else nonce
        verified = mod.checkpoint.verify_independent_publication_history_checkpoint(
            **checkpoint_inputs)
        self.assertTrue(verified["independent_publication_history_checkpoint_valid"],
                        verified["reason"])
        claims = {}
        for aid, key in zip(("custodian-a", "custodian-b"), self.private):
            raw = mod.registry._canonical(mod._claim(verified, aid, nonce, observed))
            claims[aid] = {
                "raw_claim": raw,
                "signature_hex": key.sign(mod.DOMAIN + raw).hex()}
        pin = hashlib.sha256(mod.DOMAIN + mod.registry._canonical(
            mod._roster_statement(self.keys, self.orgs, set()))).hexdigest()
        return {
            "checkpoint_inputs": checkpoint_inputs,
            "archive_claims": claims,
            "trusted_archive_keys": dict(self.keys),
            "archive_organizations": dict(self.orgs),
            "revoked_archives": set(),
            "expected_archive_roster_sha256": pin,
            "challenge_nonce_sha256": nonce,
            "externally_authenticated_now_unix": self.now}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_independent_cross_archive_publication_custody(**args)

    def test_two_independent_signed_fresh_claims_stay_hold(self):
        result = self.check()
        self.assertTrue(result["publication_custody_freshness_valid"], result["reason"])
        self.assertEqual(result["archive_count"], 2)
        self.assertEqual(result["publication_count"], 2)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_freshness_old_future_and_boolean_time_denied(self):
        for observed in (self.now - 3601, self.now + 1):
            evidence = self.prepare(self.f.inputs, observed=observed)
            self.assertEqual(mod.verify_independent_cross_archive_publication_custody(
                **evidence)["reason"], "stale-replayed-or-substituted-custody-claim")
        self.assertEqual(self.check(externally_authenticated_now_unix=True)["reason"],
                         "invalid-or-unanchored-cross-archive-custody-policy")

    def test_wrong_nonce_replay_and_substituted_checkpoint_denied(self):
        self.assertEqual(self.check(challenge_nonce_sha256="f" * 64)["reason"],
                         "stale-replayed-or-substituted-custody-claim")
        bad = dict(self.f.inputs)
        bad["expected_checkpoint_sha256"] = "f" * 64
        self.assertIn("invalid-underlying-publication-checkpoint-",
                      self.check(checkpoint_inputs=bad)["reason"])

    def test_forged_signature_noncanonical_claim_and_wrong_roster_pin(self):
        bad = {k: dict(v) for k, v in self.args["archive_claims"].items()}
        bad["custodian-a"]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(archive_claims=bad)["reason"],
                         "forged-cross-archive-custody-signature")
        bad = {k: dict(v) for k, v in self.args["archive_claims"].items()}
        bad["custodian-a"]["raw_claim"] += b" "
        self.assertEqual(self.check(archive_claims=bad)["reason"],
                         "noncanonical-cross-archive-custody-claim")
        self.assertEqual(self.check(expected_archive_roster_sha256="f" * 64)["reason"],
                         "independent-cross-archive-custody-roster-pin-mismatch")

    def test_revoked_duplicate_or_colluding_custodians_denied(self):
        self.assertEqual(self.check(
            revoked_archives={"custodian-a"})["reason"],
            "independent-cross-archive-custody-roster-pin-mismatch")
        keys = dict(self.keys)
        keys["custodian-b"] = keys["custodian-a"]
        pin = hashlib.sha256(mod.DOMAIN + mod.registry._canonical(
            mod._roster_statement(keys, self.orgs, set()))).hexdigest()
        self.assertEqual(self.check(
            trusted_archive_keys=keys, expected_archive_roster_sha256=pin)["reason"],
            "nonindependent-cross-archive-custodians")
        orgs = dict(self.orgs)
        orgs["custodian-b"] = orgs["custodian-a"]
        pin = hashlib.sha256(mod.DOMAIN + mod.registry._canonical(
            mod._roster_statement(self.keys, orgs, set()))).hexdigest()
        self.assertEqual(self.check(
            archive_organizations=orgs, expected_archive_roster_sha256=pin)["reason"],
            "nonindependent-cross-archive-custodians")

    def test_cross_role_signer_key_or_organization_denied(self):
        keys = dict(self.keys)
        keys["custodian-a"] = self.f.keys["audit-center-a"]
        pin = hashlib.sha256(mod.DOMAIN + mod.registry._canonical(
            mod._roster_statement(keys, self.orgs, set()))).hexdigest()
        self.assertEqual(self.check(
            trusted_archive_keys=keys, expected_archive_roster_sha256=pin)["reason"],
            "nonindependent-cross-archive-custodians")
        orgs = dict(self.orgs)
        orgs["custodian-a"] = self.f.f.f.publish_orgs["publisher-a"]
        pin = hashlib.sha256(mod.DOMAIN + mod.registry._canonical(
            mod._roster_statement(self.keys, orgs, set()))).hexdigest()
        self.assertEqual(self.check(
            archive_organizations=orgs, expected_archive_roster_sha256=pin)["reason"],
            "nonindependent-cross-archive-custodians")

    def test_missing_claim_and_mutated_archive_id_denied(self):
        self.assertEqual(self.check(archive_claims={
            "custodian-a": self.args["archive_claims"]["custodian-a"]})["reason"],
            "invalid-or-unanchored-cross-archive-custody-policy")
        bad = {k: dict(v) for k, v in self.args["archive_claims"].items()}
        bad["custodian-a"]["raw_claim"] = bad["custodian-b"]["raw_claim"]
        self.assertEqual(self.check(archive_claims=bad)["reason"],
                         "stale-replayed-or-substituted-custody-claim")

    def test_two_independently_custodied_policy_forks_quarantined(self):
        competing = copy.deepcopy(self.f.f.f.f.f.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        alternative_checkpoint = self.f.f.f.f.prepare(
            self.f.f.f.f.f.make_history(competing))
        alternate_first = self.f.f.f.prepare(alternative_checkpoint)
        alternate_checkpoint = self.f.prepare(self.f.f.make_history(alternate_first))
        right = self.prepare(alternate_checkpoint)
        result = mod.inspect_cross_archive_custody_conflict(self.args, right)
        self.assertTrue(result["cross_archive_policy_split_view_detected"],
                        result["reason"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")
        self.assertFalse(result["incident_persisted"])
        self.assertEqual(len(result["incident_report_sha256"]), 64)

    def test_competing_witness_succession_separate_and_same_head_not_fork(self):
        different = copy.deepcopy(self.f.f.f.proposed)
        extra = Ed25519PrivateKey.generate()
        different["members"]["archive-checkpoint-extra"] = {
            "public_key_hex": public(extra),
            "organization_id": "external-checkpoint-extra"}
        first = self.f.f.f.prepare(self.f.f.f.f.inputs, new_roster=different)
        alternative = self.f.prepare(
            self.f.f.make_history(first, proposed=self.f.f.make_successor(different)))
        result = mod.inspect_cross_archive_custody_conflict(
            self.args, self.prepare(alternative))
        self.assertTrue(result["cross_archive_witness_conflict_detected"],
                        result["reason"])
        self.assertFalse(result["cross_archive_policy_split_view_detected"])
        self.assertEqual(mod.inspect_cross_archive_custody_conflict(
            self.args, self.args)["reason"],
            "identical-custodied-publication-no-conflict")


if __name__ == "__main__":
    unittest.main()
