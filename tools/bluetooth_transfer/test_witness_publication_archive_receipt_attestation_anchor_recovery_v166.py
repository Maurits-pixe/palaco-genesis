"""Isolated v16.6 recovery protocol regressions with actual signatures.

Only the expensive nested v16.5 proof replay is mocked here. A separate
integration test uses the real v16.5 fixture and full replay.
"""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_anchor_recovery_v166 as recovery
import test_witness_publication_archive_receipt_attestation_comparison_ledger_v165 as fixtures
from witness_publication_archive_receipt_attestation_comparison_ledger_v165 import initialize
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class RecoveryProtocolTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "ledger.sqlite"
        initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.witnesses = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.event = b"fixture-event"
        self.pin = digest(self.event)
        self.original = {"trusted_auditors": {}, "first": {
            "trusted_archivists": {}, "trusted_recipients": {}}, "second": {
            "trusted_archivists": {}, "trusted_recipients": {}}}
        mock = patch.object(recovery, "verify_record", return_value={
            "status": "VERIFIED_PINNED_SIGNED_ATTESTATION_COMPARISON_EVENT",
            "event_digest": self.pin, "decision": "HOLD", "authorization": "DENY"})
        mock.start()
        self.addCleanup(mock.stop)
        archivist_keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.archivists = {public_id(k.public_key()): k.public_key() for k in archivist_keys}
        self.args = dict(ledger_id="1"*64, prior_head=ZERO, prior_count=0,
                         event=self.event, event_pin=self.pin, original=self.original,
                         event_nonce="2"*64, intent_nonce="3"*64, archivists=self.archivists)
        self.raw = recovery.create_intent(**self.args, witness_keys=self.keys)

    def verify(self, raw=None, **changes):
        raw = self.raw if raw is None else raw
        args = dict(self.args, raw=raw, intent_pin=digest(raw),
                    witnesses=self.witnesses)
        args.update(changes)
        return recovery.verify_intent(**args)

    def inspect(self, **changes):
        args = dict(self.args, path=self.path, raw=self.raw,
                    intent_pin=digest(self.raw), witnesses=self.witnesses,
                    prior_originals=[], external_head=ZERO, external_count=0)
        args.update(changes)
        return recovery.inspect_recovery(**args)

    def local_candidate(self):
        with sqlite3.connect(self.path) as con:
            con.execute("INSERT INTO attestation_comparisons VALUES (?,?,?,?,?,?)",
                        (1, self.pin, "p", "a", "n", self.event))

    def test_signed_intent(self):
        self.assertEqual(self.verify()["next_head"], self.pin)

    def test_wrong_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(intent_pin=ZERO)

    def test_wrong_ledger(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(ledger_id="4"*64)

    def test_boolean_count(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_count=False)

    def test_forged_signature(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_duplicate_witness(self):
        with self.assertRaises(EvidenceRejected):
            recovery.create_intent(**self.args, witness_keys=(self.keys[0],)*2)

    def test_witness_role_overlap(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(archivists=self.witnesses)

    def test_no_local_commit(self):
        before = self.path.read_bytes()
        result = self.inspect()  # actual empty v16.5 replay requires real roster
        self.assertEqual(result["status"], "LOCAL_COMMIT_NOT_OBSERVED")
        self.assertEqual(self.path.read_bytes(), before)

    def test_candidate_waits_for_cas(self):
        self.local_candidate()
        with patch.object(recovery, "_replay") as replay:
            self.assertEqual(self.inspect()["status"], "LOCAL_COMMIT_AWAITS_EXTERNAL_CAS")
            replay.assert_called_once()

    def test_confirmed_candidate(self):
        self.local_candidate()
        with patch.object(recovery, "_replay"):
            self.assertEqual(self.inspect(external_head=self.pin, external_count=1)["status"],
                             "LOCAL_AND_EXTERNAL_ANCHORS_MATCH")

    def test_external_ahead_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(external_head=self.pin, external_count=1)

    def test_conflicting_external_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(external_head="4"*64, external_count=1)

    def test_wrong_local_payload_denied(self):
        self.local_candidate()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE attestation_comparisons SET payload=?", (b"other",))
        with patch.object(recovery, "_replay"), self.assertRaises(EvidenceRejected):
            self.inspect()


class RealRecoveryIntegrationTests(unittest.TestCase):
    def test_real_signed_commit_awaiting_anchor(self):
        f = fixtures.DurableSignedProofLedgerAttestationRegistryTests(
            methodName="test_atomic_first_record_and_full_independent_replay")
        f.setUp()
        self.addCleanup(f.doCleanups)
        keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        witnesses = {public_id(k.public_key()): k.public_key() for k in keys}
        args = dict(ledger_id="1"*64, prior_head=ZERO, prior_count=0,
                    event=f.event, event_pin=digest(f.event), original=f.original,
                    event_nonce=fixtures.NONCE, intent_nonce="3"*64, archivists=f.roster)
        raw = recovery.create_intent(**args, witness_keys=keys)
        f.store()
        result = recovery.inspect_recovery(**args, path=f.path, raw=raw,
                    intent_pin=digest(raw), witnesses=witnesses, prior_originals=[],
                    external_head=ZERO, external_count=0)
        self.assertEqual(result["status"], "LOCAL_COMMIT_AWAITS_EXTERNAL_CAS")
        self.assertEqual(result["authorization"], "DENY")
