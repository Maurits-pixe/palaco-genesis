"""v16.5 signed comparison ledger and atomic append regressions."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_witness_publication_archive_receipt_attestation_history_proof_v164 as fixtures
from witness_publication_archive_receipt_attestation_comparison_ledger_v165 import (
    create_record, verify_record, initialize, inspect, append,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class DurableSignedProofLedgerAttestationRegistryTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.DualAuditorAttestationRegisterComparisonTests(
            methodName="test_signed_genuine_comparison_history_fork")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "proof-ledger-attestations.sqlite"
        initialize(self.path)
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.original = {
            "raw": fixture.proof,
            "independent_proof_digest": digest(fixture.proof),
            "first": fixture.first,
            "second": fixture.second,
            "nonce": "a" * 64,  # Original signed proof nonce, distinct from ledger nonce.
            "trusted_auditors": fixture.roster,
        }
        self.event = self.sign()

    def sign(self, **changes):
        args = {
            "original": self.original, "sequence": 1,
            "previous_digest": ZERO, "nonce": NONCE,
            "archivists": self.keys,
        }
        args.update(changes)
        return create_record(**args)

    def verify(self, event=None, **changes):
        raw = self.event if event is None else event
        args = {
            "raw": raw, "independent_event_digest": digest(raw),
            "original": self.original, "sequence": 1,
            "previous_digest": ZERO, "nonce": NONCE,
            "trusted_archivists": self.roster,
        }
        args.update(changes)
        return verify_record(**args)

    def store(self, event=None, **changes):
        args = {
            "path": self.path, "independently_pinned_prior_head": ZERO,
            "independently_pinned_prior_count": 0,
            "prior_original_sources": [],
            "independent_event_digest": digest(self.event if event is None else event),
            "raw": self.event if event is None else event,
            "original": self.original, "nonce": NONCE,
            "trusted_archivists": self.roster,
        }
        args.update(changes)
        return append(**args)

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute(
                "SELECT COUNT(*) FROM attestation_comparisons").fetchone()[0]


    def test_atomic_first_record_and_full_independent_replay(self):
        saved = self.store()
        result = inspect(self.path, saved["latest_digest"], 1,
                         [self.original], self.roster)
        self.assertEqual(result["entries"], 1)
        self.assertEqual(result["latest_digest"], digest(self.event))
        self.assertEqual(result["authorization"], "DENY")

    def test_empty_pinned_history(self):
        self.assertEqual(inspect(self.path, ZERO, 0, [], self.roster)["entries"], 0)

    def test_stale_high_water_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 1, [self.original], self.roster)

    def test_truncated_history_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 0, [], self.roster)


    def test_duplicate_original_proof_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()
        self.assertEqual(self.rows(), 1)


    def test_forged_one_ledger_signature_denied(self):
        changed = json.loads(self.event)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(event=serialize(changed))


    def test_changed_stored_pair_index_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute(
                "UPDATE attestation_comparisons SET archive_pair_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.event), 1,
                    [self.original], self.roster)


    def test_two_competing_writers_only_one_commits(self):
        barrier = Barrier(2)
        def writer():
            barrier.wait(timeout=10)
            try:
                self.store()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: writer(), range(2)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.rows(), 1)

    def test_external_count_required(self):
        with self.assertRaises(EvidenceRejected):
            self.store(independently_pinned_prior_count=True)
        self.assertEqual(self.rows(), 0)

    def test_wrong_external_event_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(independent_event_digest=ZERO)
        self.assertEqual(self.rows(), 0)

    def test_direct_auditor_key_reuse_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(archivists=(self.fx.keys[0], self.keys[1]))

    def test_unexpected_trigger_rejected_before_append(self):
        with sqlite3.connect(self.path) as con:
            con.execute("CREATE TRIGGER sqliteXunexpected AFTER INSERT ON attestation_comparisons "
                        "BEGIN DELETE FROM attestation_comparisons; END")
        with self.assertRaises(EvidenceRejected):
            self.store()
        self.assertEqual(self.rows(), 0)

    def test_inspection_is_read_only(self):
        self.store()
        before = self.path.read_bytes()
        inspect(self.path, digest(self.event), 1, [self.original], self.roster)
        self.assertEqual(self.path.read_bytes(), before)

    def test_reversed_pair_rejected_at_current_head(self):
        self.store()
        raw = self.fx.sign(first=self.fx.second, second=self.fx.first)
        original = dict(self.original, raw=raw, independent_proof_digest=digest(raw),
                        first=self.fx.second, second=self.fx.first)
        nonce = "f" * 64
        event = self.sign(original=original, sequence=2,
                          previous_digest=digest(self.event), nonce=nonce)
        with self.assertRaises(EvidenceRejected):
            self.store(event=event, original=original, nonce=nonce,
                       independently_pinned_prior_head=digest(self.event),
                       independently_pinned_prior_count=1,
                       prior_original_sources=[self.original])
        self.assertEqual(self.rows(), 1)


if __name__ == "__main__":
    unittest.main()
