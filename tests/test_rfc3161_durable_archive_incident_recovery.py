"""PALACO v5.3 durable conflict ledger and independent HOLD-only recovery tests."""
import copy
import hashlib
import importlib.util
import sqlite3
import tempfile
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


mod = load("durable_archive_incident_recovery_v53",
           "tools/rfc3161_durable_archive_incident_recovery.py")
fixture = load("archive_custody_v52_fixture",
               "tests/test_rfc3161_egress_publication_custody_freshness.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class DurableIncidentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.CrossArchivePublicationCustodyTests(
            "test_two_independent_signed_fresh_claims_stay_hold")
        self.f.setUp()
        competing = copy.deepcopy(self.f.f.f.f.f.f.second_policy)
        competing["archive_tls_spki_sha256"]["remote-b"] = "e" * 64
        checkpoint = self.f.f.f.f.f.prepare(
            self.f.f.f.f.f.f.make_history(competing))
        first = self.f.f.f.f.prepare(checkpoint)
        other_checkpoint = self.f.f.prepare(self.f.f.f.make_history(first))
        self.right = self.f.prepare(other_checkpoint)
        self.left = self.f.args
        conflict = mod.custody.inspect_cross_archive_custody_conflict(
            self.left, self.right)
        self.assertIn("incident_report_sha256", conflict)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / "incident.sqlite")
        self.record = self.append()
        self.assertTrue(self.record["incident_ledger_valid"], self.record["reason"])
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"recovery-a": public(self.private[0]),
                     "recovery-b": public(self.private[1])}
        self.orgs = {"recovery-a": "independent-recovery-a",
                     "recovery-b": "independent-recovery-b"}
        self.nonce = hashlib.sha256(b"independent-recovery-request-v53").hexdigest()
        candidate = mod.custody.verify_independent_cross_archive_publication_custody(
            **self.left)
        incident = {
            "incident_entry_sha256": self.record["incident_entry_sha256"],
            "incident_report_sha256": self.record["incident_report_sha256"],
            "ledger_sequence": self.record["ledger_sequence"]}
        self.statement = mod.registry._canonical(
            mod._recovery_statement(incident, candidate, self.nonce))
        self.recovery = {
            "database_path": self.db,
            "expected_terminal_entry_sha256": self.record["incident_entry_sha256"],
            "expected_entry_count": 1,
            "candidate_custody_inputs": self.left,
            "recovery_challenge_nonce_sha256": self.nonce,
            "raw_recovery_attestation": self.statement,
            "expected_recovery_attestation_sha256": hashlib.sha256(
                mod.RECOVERY_DOMAIN + self.statement).hexdigest(),
            "recovery_signatures": [
                {"signer_id": aid, "signature_hex": private.sign(
                    mod.RECOVERY_DOMAIN + self.statement).hex()}
                for aid, private in zip(("recovery-a", "recovery-b"), self.private)],
            "recovery_public_keys": dict(self.keys),
            "recovery_organizations": dict(self.orgs),
            "revoked_recovery_signers": set()}

    def append(self, head=None, seq=1, left=None, right=None):
        return mod.append_independent_custody_incident(
            self.db, self.left if left is None else left,
            self.right if right is None else right,
            mod.GENESIS_HASH if head is None else head, seq)

    def verify_recovery(self, **kw):
        args = dict(self.recovery)
        args.update(kw)
        return mod.verify_independent_incident_recovery(**args)

    def test_conflict_record_committed_to_durable_append_only_ledger(self):
        self.assertTrue(Path(self.db).is_file())
        out = mod.verify_durable_incident_ledger(
            self.db, self.record["incident_entry_sha256"], 1)
        self.assertTrue(out["incident_ledger_valid"], out["reason"])
        self.assertEqual(out["incident_count"], 1)
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_external_head_pin_and_concurrency_cas_replay_denied(self):
        self.assertEqual(self.append()["reason"], "independent-ledger-head-cas-mismatch")
        self.assertEqual(self.append(head="f" * 64, seq=2)["reason"],
                         "independent-ledger-head-cas-mismatch")
        self.assertEqual(mod.verify_durable_incident_ledger(
            self.db, "f" * 64, 1)["reason"],
            "durable-ledger-rollback-or-external-head-mismatch")

    def test_immutable_database_update_and_delete_denied(self):
        with sqlite3.connect(self.db) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE incident_evidence SET sequence = 8")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM incident_evidence")
        self.assertTrue(mod.verify_durable_incident_ledger(
            self.db, self.record["incident_entry_sha256"], 1)["incident_ledger_valid"])

    def test_invalid_or_nonconflicting_evidence_cannot_be_logged(self):
        out = self.append(head=self.record["incident_entry_sha256"],
                          seq=2, right=self.left)
        self.assertEqual(out["reason"], "no-verified-custody-incident-for-persistence")
        out = self.append(head=self.record["incident_entry_sha256"],
                          seq=2, right={})
        self.assertEqual(out["reason"], "no-verified-custody-incident-for-persistence")

    def test_second_append_is_linked_and_old_snapshot_cannot_pass(self):
        next_record = self.append(
            head=self.record["incident_entry_sha256"], seq=2)
        self.assertTrue(next_record["incident_ledger_valid"], next_record["reason"])
        self.assertEqual(next_record["previous_entry_sha256"],
                         self.record["incident_entry_sha256"])
        self.assertTrue(mod.verify_durable_incident_ledger(
            self.db, next_record["incident_entry_sha256"], 2)["incident_ledger_valid"])
        self.assertEqual(mod.verify_durable_incident_ledger(
            self.db, self.record["incident_entry_sha256"], 1)["reason"],
            "durable-ledger-rollback-or-external-head-mismatch")

    def test_two_independent_recovery_signatures_still_hold(self):
        out = self.verify_recovery()
        self.assertTrue(out["recovery_attestation_valid"], out["reason"])
        self.assertTrue(out["incident_ledger_valid"])
        self.assertEqual(out["recovery_signer_count"], 2)
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertEqual(out["release_gate"], "HOLD")
        self.assertEqual(out["state"], "quarantined")

    def test_recovery_nonce_pin_and_binding_replay_denied(self):
        self.assertEqual(self.verify_recovery(
            recovery_challenge_nonce_sha256="f" * 64)["reason"],
            "recovery-incident-attestation-binding-mismatch")
        self.assertEqual(self.verify_recovery(
            expected_recovery_attestation_sha256="f" * 64)["reason"],
            "independent-recovery-attestation-pin-mismatch")
        self.assertEqual(self.verify_recovery(
            expected_terminal_entry_sha256="f" * 64)["reason"],
            "unverified-recovery-incident-ledger")

    def test_revoked_duplicate_or_colluding_recovery_signers_denied(self):
        self.assertEqual(self.verify_recovery(
            revoked_recovery_signers={"recovery-a"})["reason"],
            "duplicate-or-revoked-recovery-signer")
        duplicates = [dict(self.recovery["recovery_signatures"][0])] * 2
        self.assertEqual(self.verify_recovery(
            recovery_signatures=duplicates)["reason"],
            "duplicate-or-revoked-recovery-signer")
        orgs = dict(self.orgs)
        orgs["recovery-b"] = orgs["recovery-a"]
        self.assertEqual(self.verify_recovery(
            recovery_organizations=orgs)["reason"],
            "nonindependent-recovery-signer")

    def test_forged_signature_or_cross_role_signer_fails_closed(self):
        forged = [dict(x) for x in self.recovery["recovery_signatures"]]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.verify_recovery(
            recovery_signatures=forged)["reason"],
            "invalid-recovery-evidence-or-signature")
        keys = dict(self.keys)
        keys["recovery-a"] = self.f.keys["custodian-a"]
        self.assertEqual(self.verify_recovery(
            recovery_public_keys=keys)["reason"],
            "nonindependent-recovery-signer")


if __name__ == "__main__":
    unittest.main()
