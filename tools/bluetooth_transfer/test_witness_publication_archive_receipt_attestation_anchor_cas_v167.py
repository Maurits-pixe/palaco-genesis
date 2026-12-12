"""v16.7 real signed SQLite CAS tests; nested local replay mocked in unit tests."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_anchor_cas_v167 as cas
import witness_publication_archive_receipt_attestation_anchor_recovery_v166 as recovery
import test_witness_publication_archive_receipt_attestation_comparison_ledger_v165 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class ReferenceCASTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "anchor.sqlite"
        self.local = Path(folder.name) / "local.sqlite"
        cas.initialize(self.path)
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key()
        self.service, self.ledger = "1"*64, "2"*64
        self.event, self.raw = b"event", b"intent"
        self.pin, self.intent_pin = digest(self.event), digest(self.raw)
        self.original = {"trusted_auditors": {}, "first": {
            "trusted_archivists": {}, "trusted_recipients": {}}, "second": {
            "trusted_archivists": {}, "trusted_recipients": {}}}
        mock = patch.object(cas, "inspect_recovery", return_value={
            "status": "LOCAL_COMMIT_AWAITS_EXTERNAL_CAS", "ledger_id": self.ledger,
            "intent_digest": self.intent_pin, "candidate_head": self.pin,
            "candidate_count": 1, "decision": "HOLD", "authorization": "DENY"})
        self.mock = mock.start()
        self.addCleanup(mock.stop)

    def advance(self, **changes):
        args = dict(path=self.path, local_path=self.local, service_id=self.service,
                    ledger_id=self.ledger, trusted_issuer=self.pub, issuer_key=self.key,
                    prior_head=ZERO, prior_count=0, previous_receipt=ZERO, raw=self.raw,
                    intent_pin=self.intent_pin, prior_originals=[], event=self.event,
                    event_pin=self.pin, original=self.original, event_nonce="3"*64,
                    intent_nonce="4"*64, archivists={}, witnesses={})
        args.update(changes)
        return cas.advance(**args)

    def inspect(self, head=ZERO, count=0, pin=ZERO):
        return cas.inspect(self.path, self.service, self.ledger, self.pub, head, count, pin)

    def test_commit_and_readback(self):
        result = self.advance()
        self.assertEqual(self.inspect(self.pin, 1, result["receipt_digest"])["authorization"], "DENY")
        self.assertEqual(cas.recover_receipt(self.path, self.service, self.ledger,
                         self.pub, self.pin, 1, result["receipt_digest"]), result["receipt"])

    def test_stale_cas_denied(self):
        self.advance()
        with self.assertRaises(EvidenceRejected):
            self.advance()

    def test_old_pin_denied_after_commit(self):
        self.advance()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_missing_local_commit_denied(self):
        self.mock.return_value["status"] = "LOCAL_COMMIT_NOT_OBSERVED"
        with self.assertRaises(EvidenceRejected):
            self.advance()
        self.assertEqual(self.inspect()["count"], 0)

    def test_conflicting_candidate_denied(self):
        self.mock.return_value["candidate_head"] = "5"*64
        with self.assertRaises(EvidenceRejected):
            self.advance()
        self.assertEqual(self.inspect()["count"], 0)

    def test_issuer_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.advance(witnesses={public_id(self.pub): self.pub})

    def test_wrong_issuer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.advance(issuer_key=Ed25519PrivateKey.generate())

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.advance(local_path=self.path)

    def test_forged_receipt_denied(self):
        result = self.advance()
        doc = json.loads(result["receipt"])
        doc["signature"] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            cas.verify_receipt(raw, digest(raw), self.service, self.ledger,
                               self.pub, ZERO, 0, ZERO)

    def test_changed_index_denied(self):
        result = self.advance()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE advancements SET intent_nonce=?", ("6"*64,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.pin, 1, result["receipt_digest"])

    def test_concurrent_writers_one_wins(self):
        def write():
            try:
                self.advance()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: write(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])

    def test_failed_insert_leaves_genesis(self):
        with patch.object(cas, "_replay", side_effect=[{}, EvidenceRejected("post-check")]):
            with self.assertRaises(EvidenceRejected):
                self.advance()
        self.assertEqual(self.inspect()["count"], 0)

    def test_read_only_inspection(self):
        result = self.advance()
        before = self.path.read_bytes()
        self.inspect(self.pin, 1, result["receipt_digest"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_second_successor_and_receipt_chain(self):
        first = self.advance()
        event, raw = b"event-2", b"intent-2"
        head, pin = digest(event), digest(raw)
        self.mock.return_value.update(candidate_head=head, candidate_count=2, intent_digest=pin)
        second = self.advance(prior_head=self.pin, prior_count=1,
                    previous_receipt=first["receipt_digest"], event=event, event_pin=head,
                    raw=raw, intent_pin=pin, intent_nonce="7"*64)
        self.assertEqual(self.inspect(head, 2, second["receipt_digest"])["count"], 2)

    def test_repeated_nonce_denied_at_next_anchor(self):
        first = self.advance()
        event, raw = b"event-2", b"intent-2"
        head, pin = digest(event), digest(raw)
        self.mock.return_value.update(candidate_head=head, candidate_count=2, intent_digest=pin)
        with self.assertRaises(EvidenceRejected):
            self.advance(prior_head=self.pin, prior_count=1,
                         previous_receipt=first["receipt_digest"], event=event, event_pin=head,
                         raw=raw, intent_pin=pin)
        self.assertEqual(self.inspect(self.pin, 1, first["receipt_digest"])["count"], 1)


class RealCASIntegrationTests(unittest.TestCase):
    def test_full_signed_local_evidence_to_reference_anchor(self):
        f = fixtures.DurableSignedProofLedgerAttestationRegistryTests(
            methodName="test_atomic_first_record_and_full_independent_replay")
        f.setUp()
        self.addCleanup(f.doCleanups)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "anchor.sqlite"
        cas.initialize(path)
        keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        witnesses = {public_id(k.public_key()): k.public_key() for k in keys}
        issuer = Ed25519PrivateKey.generate()
        ledger, service = "1"*64, "2"*64
        pin = digest(f.event)
        raw = recovery.create_intent(ledger, ZERO, 0, f.event, pin, f.original,
                                     fixtures.NONCE, "3"*64, f.roster, keys)
        f.store()
        result = cas.advance(path, f.path, service, ledger, issuer.public_key(), issuer,
                             ZERO, 0, ZERO, raw, digest(raw), [], f.event, pin, f.original,
                             fixtures.NONCE, "3"*64, f.roster, witnesses)
        self.assertEqual(cas.inspect(path, service, ledger, issuer.public_key(),
                         pin, 1, result["receipt_digest"])["authorization"], "DENY")
