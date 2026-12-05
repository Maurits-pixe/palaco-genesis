"""v15.7 durable signed comparison-history proof register and local CAS regressions."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_comparison_history_proof_v156 import (
    DualAuditorComparisonHistoryProofTests,
)
from witness_publication_archive_receipt_comparison_history_proof_ledger_v157 import (
    create_record, verify_record, initialize, inspect, append,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class DurableSignedComparisonHistoryProofLedgerTests(unittest.TestCase):
    def setUp(self):
        fixture = DualAuditorComparisonHistoryProofTests(
            methodName="test_signed_genuine_comparison_history_fork")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "comparison-history-proofs.sqlite"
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
            "prior_original_sources": [],
            "raw": self.event if event is None else event,
            "original": self.original, "nonce": NONCE,
            "trusted_archivists": self.roster,
        }
        args.update(changes)
        return append(**args)

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute(
                "SELECT COUNT(*) FROM comparison_history_proofs").fetchone()[0]

    def test_original_and_ledger_nonce_domains_must_be_independent(self):
        self.assertNotEqual(self.original["nonce"], NONCE)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_signed_comparison_event_replays_both_original_archives(self):
        checked = self.verify()
        self.assertEqual(
            checked["status"], "VERIFIED_PINNED_SIGNED_COMPARISON_HISTORY_PROOF_EVENT")
        self.assertEqual(checked["proof_digest"], digest(self.fx.proof))
        self.assertEqual(checked["classification"],
                         "CONFLICTING_VERIFIED_COMPARISON_HISTORY_SUCCESSORS")
        self.assertEqual(checked["authorization"], "DENY")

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

    def test_missing_original_evidence_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.event), 1, [], self.roster)

    def test_duplicate_original_proof_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()
        self.assertEqual(self.rows(), 1)

    def test_wrong_original_comparison_pin_denied(self):
        changed = dict(self.original)
        changed["independent_proof_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(original=changed)

    def test_missing_original_received_archive_denied(self):
        changed = dict(self.original)
        changed["second"] = {}
        with self.assertRaises(EvidenceRejected):
            self.verify(original=changed)

    def test_wrong_predecessor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(previous_digest="a" * 64)

    def test_forged_one_ledger_signature_denied(self):
        changed = json.loads(self.event)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(event=serialize(changed))

    def test_missing_second_archivist_denied(self):
        changed = json.loads(self.event)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(event=serialize(changed))

    def test_duplicate_archivist_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(archivists=(self.keys[0], self.keys[0]))

    def test_changed_stored_pair_index_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute(
                "UPDATE comparison_history_proofs SET archive_pair_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.event), 1,
                    [self.original], self.roster)

    def test_deleted_event_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM comparison_history_proofs")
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

    def test_no_silent_reinitialize(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_noncanonical_record_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(event=self.event + b" ")


if __name__ == "__main__":
    unittest.main()
