"""PALACO v5.4 independent incident replica and recovery-chain regressions."""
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


mod = load("incident_replica_recovery_v54",
           "tools/rfc3161_incident_replica_recovery_continuity.py")
fixture = load("incident_recovery_fixture_v53",
               "tests/test_rfc3161_durable_archive_incident_recovery.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentIncidentReplicationTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.DurableIncidentRecoveryTests(
            "test_conflict_record_committed_to_durable_append_only_ledger")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {"replica-a": public(self.private[0]),
                     "replica-b": public(self.private[1])}
        self.orgs = {"replica-a": "remote-custody-one",
                     "replica-b": "remote-custody-two"}
        self.nonce = hashlib.sha256(b"replica-challenge-v54").hexdigest()
        self.head = self.f.record["incident_entry_sha256"]
        self.snapshot, report = mod._snapshot(self.f.db, self.head, 1)
        self.receipts = {}
        for aid, private in zip(("replica-a", "replica-b"), self.private):
            raw = mod.registry._canonical({
                "schema_version": "5.4.0", "replica_id": aid,
                "ledger_head_sha256": self.head, "ledger_entry_count": 1,
                "ledger_snapshot_sha256": self.snapshot,
                "incident_report_sha256": report,
                "challenge_nonce_sha256": self.nonce})
            self.receipts[aid] = {
                "raw_receipt": raw,
                "signature_hex": private.sign(mod.REPLICA_DOMAIN + raw).hex()}
        self.replica_args = {
            "database_path": self.f.db, "expected_ledger_head_sha256": self.head,
            "expected_ledger_entry_count": 1,
            "expected_snapshot_sha256": self.snapshot,
            "challenge_nonce_sha256": self.nonce,
            "replica_receipts": self.receipts,
            "replica_keys": self.keys,
            "replica_organizations": self.orgs,
            "revoked_replicas": set()}
        self.chain_private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.chain_keys = {"review-a": public(self.chain_private[0]),
                           "review-b": public(self.chain_private[1])}
        self.chain_orgs = {"review-a": "forensic-review-one",
                           "review-b": "forensic-review-two"}
        self.initial = "c" * 64
        self.chain = self.make_chain()

    def make_chain(self):
        previous = self.initial
        records = []
        candidate = mod.incident.custody.verify_independent_cross_archive_publication_custody(
            **self.f.left)
        for ordinal in (1, 2):
            raw = mod.registry._canonical(mod._recovery_chain_entry(
                previous, ordinal, self.head, 1,
                self.f.recovery["expected_recovery_attestation_sha256"], candidate))
            signatures = [
                {"signer_id": aid, "signature_hex": private.sign(
                    mod.RECOVERY_CHAIN_DOMAIN + raw).hex()}
                for aid, private in zip(("review-a", "review-b"), self.chain_private)]
            records.append({
                "v53_inputs": dict(self.f.recovery), "raw_chain_entry": raw,
                "signature_set": signatures})
            previous = hashlib.sha256(mod.RECOVERY_CHAIN_DOMAIN + raw).hexdigest()
        self.terminal = previous
        return records

    def replica(self, **kw):
        args = dict(self.replica_args)
        args.update(kw)
        return mod.verify_independent_incident_replica_receipts(**args)

    def verify_chain(self, **kw):
        args = {
            "database_path": self.f.db,
            "expected_ledger_head_sha256": self.head,
            "expected_ledger_entry_count": 1,
            "recovery_entries": self.chain,
            "expected_initial_recovery_sha256": self.initial,
            "expected_terminal_recovery_sha256": self.terminal,
            "recovery_keys": self.chain_keys,
            "recovery_organizations": self.chain_orgs,
            "revoked_recovery_signers": set()}
        args.update(kw)
        return mod.verify_historical_recovery_continuity(**args)

    def test_two_independent_replica_receipts_hold(self):
        result = self.replica()
        self.assertTrue(result["independent_incident_replication_valid"], result["reason"])
        self.assertEqual(result["replica_count"], 2)
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")
        self.assertEqual(result["state"], "quarantined")

    def test_missing_deleted_incident_or_old_external_head_denied(self):
        self.assertFalse(self.replica(expected_ledger_entry_count=0)[
            "independent_incident_replication_valid"])
        self.assertFalse(self.replica(expected_ledger_head_sha256="f" * 64)[
            "independent_incident_replication_valid"])
        next_row = self.f.append(head=self.head, seq=2)
        self.assertTrue(next_row["incident_ledger_valid"])
        self.assertFalse(self.replica()["independent_incident_replication_valid"])

    def test_snapshot_pin_nonce_and_truncated_receipt_denied(self):
        self.assertEqual(self.replica(expected_snapshot_sha256="f" * 64)["reason"],
                         "external-incident-snapshot-pin-mismatch")
        self.assertEqual(self.replica(challenge_nonce_sha256="f" * 64)["reason"],
                         "replica-head-or-snapshot-substitution")
        receipts = {k: dict(v) for k, v in self.receipts.items()}
        receipts["replica-a"]["raw_receipt"] += b" "
        self.assertEqual(self.replica(replica_receipts=receipts)["reason"],
                         "replica-head-or-snapshot-substitution")

    def test_forged_duplicate_revoked_or_colluding_replicas_denied(self):
        receipts = {k: dict(v) for k, v in self.receipts.items()}
        receipts["replica-a"]["signature_hex"] = "0" * 128
        self.assertFalse(self.replica(replica_receipts=receipts)[
            "independent_incident_replication_valid"])
        self.assertEqual(self.replica(revoked_replicas={"replica-a"})["reason"],
                         "invalid-or-revoked-replica-identity")
        keys = dict(self.keys)
        keys["replica-b"] = keys["replica-a"]
        self.assertEqual(self.replica(replica_keys=keys)["reason"],
                         "nonindependent-incident-replica")
        orgs = dict(self.orgs)
        orgs["replica-b"] = orgs["replica-a"]
        self.assertEqual(self.replica(replica_organizations=orgs)["reason"],
                         "nonindependent-incident-replica")

    def test_two_cryptographically_chained_recoveries_stay_hold(self):
        result = self.verify_chain()
        self.assertTrue(result["historical_recovery_continuity_valid"], result["reason"])
        self.assertEqual(result["recovery_count"], 2)
        self.assertEqual(result["terminal_recovery_sha256"], self.terminal)
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_missing_or_reordered_recovery_history_denied(self):
        self.assertEqual(self.verify_chain(recovery_entries=self.chain[:1])["reason"],
                         "invalid-historical-recovery-policy")
        self.assertEqual(self.verify_chain(recovery_entries=list(reversed(self.chain)))[
            "reason"], "recovery-history-link-or-progress-rollback")
        self.assertEqual(self.verify_chain(recovery_entries=self.chain * 2)[
            "reason"], "recovery-history-link-or-progress-rollback")

    def test_recovery_head_pin_and_terminal_rollback_denied(self):
        self.assertEqual(self.verify_chain(expected_ledger_head_sha256="f" * 64)["reason"],
                         "unverified-historical-recovery-ledger")
        self.assertEqual(self.verify_chain(expected_terminal_recovery_sha256="f" * 64)[
            "reason"], "independently-pinned-recovery-history-terminal-mismatch")
        self.assertEqual(self.verify_chain(expected_initial_recovery_sha256="f" * 64)[
            "reason"], "recovery-history-link-or-progress-rollback")

    def test_forged_revoked_duplicate_or_colluding_recovery_history_denied(self):
        records = copy.deepcopy(self.chain)
        records[1]["signature_set"][0]["signature_hex"] = "0" * 128
        self.assertEqual(self.verify_chain(recovery_entries=records)["reason"],
                         "invalid-recovery-history-evidence-or-signature")
        self.assertEqual(self.verify_chain(revoked_recovery_signers={"review-a"})["reason"],
                         "duplicate-or-revoked-recovery-history-signer")
        records = copy.deepcopy(self.chain)
        records[1]["signature_set"] = [records[1]["signature_set"][0]] * 2
        self.assertEqual(self.verify_chain(recovery_entries=records)["reason"],
                         "duplicate-or-revoked-recovery-history-signer")
        orgs = dict(self.chain_orgs)
        orgs["review-b"] = orgs["review-a"]
        self.assertEqual(self.verify_chain(recovery_organizations=orgs)["reason"],
                         "nonindependent-recovery-history-signer")

    def test_substituted_recovery_candidate_or_attestation_denied(self):
        records = copy.deepcopy(self.chain)
        records[1]["v53_inputs"]["expected_recovery_attestation_sha256"] = "f" * 64
        self.assertEqual(self.verify_chain(recovery_entries=records)["reason"],
                         "unverified-historical-recovery-attestation")
        records = copy.deepcopy(self.chain)
        records[0]["raw_chain_entry"] += b" "
        self.assertEqual(self.verify_chain(recovery_entries=records)["reason"],
                         "recovery-history-link-or-progress-rollback")


if __name__ == "__main__":
    unittest.main()
