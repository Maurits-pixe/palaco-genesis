"""v14.2 durable recovery history and signed assessment regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_comparison_recovery_v141 import (
    ReadOnlyInterruptedComparisonRecoveryTests,
)
from witness_publication_archive_receipt_recovery_history_v142 import (
    create_record, verify_record, initialize, inspect, append,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class DurableSignedRecoveryHistoryTests(unittest.TestCase):
    def setUp(self):
        fx = ReadOnlyInterruptedComparisonRecoveryTests(
            methodName="test_prepared_but_never_committed_no_automatic_retry")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "recovery-history.sqlite"
        initialize(self.path)
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.source = self.source_at_current_snapshot()
        self.raw = self.sign()

    def source_at_current_snapshot(self):
        fx = self.fx
        return {
            "path": fx.fx.path,
            "independent_snapshot_digest": digest(fx.fx.path.read_bytes()),
            "ticket": fx.ticket,
            "independent_ticket_digest": digest(fx.ticket),
            "candidate": fx.fx.fx.raw,
            "independent_prior_head": ZERO,
            "independent_prior_count": 0,
            "independent_prior_sources": [],
            "independent_source": fx.fx.evidence,
            "trusted_custodians": fx.fx.fx.roster,
            "trusted_auditors": fx.audit_roster,
        }

    def sign(self, **changes):
        args = dict(source=self.source, sequence=1, previous_digest=ZERO,
                    nonce=NONCE, archivists=self.keys)
        args.update(changes)
        return create_record(**args)

    def verify_record(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = dict(raw=signed, independent_record_digest=digest(signed),
                    source=self.source, sequence=1, previous_digest=ZERO,
                    nonce=NONCE, trusted_archivists=self.roster)
        args.update(changes)
        return verify_record(**args)

    def store(self, raw=None, **changes):
        args = dict(path=self.path, pinned_prior_head=ZERO, prior_sources=[],
                    raw=self.raw if raw is None else raw,
                    next_source=self.source, nonce=NONCE,
                    trusted_archivists=self.roster)
        args.update(changes)
        return append(**args)

    def test_signed_prepared_recovery_record(self):
        result = self.verify_record()
        self.assertEqual(result["classification"], "PREPARED_NOT_COMMITTED_NO_RETRY")
        self.assertEqual(result["authorization"], "DENY")

    def test_atomic_record_and_full_historical_replay(self):
        entry = self.store()
        result = inspect(self.path, entry["latest_digest"], 1,
                         [self.source], self.roster)
        self.assertEqual(result["entries"], 1)
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(self.fx.fx.rows(), 0)

    def test_empty_anchored_history(self):
        self.assertEqual(inspect(self.path, ZERO, 0, [], self.roster)["entries"], 0)

    def test_stale_high_water_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 1, [self.source], self.roster)

    def test_truncated_history_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 0, [], self.roster)

    def test_missing_original_source_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [], self.roster)

    def test_duplicate_ticket_denied(self):
        self.store()
        candidate = self.sign(sequence=2, previous_digest=digest(self.raw),
                              nonce="b" * 64)
        with self.assertRaises(EvidenceRejected):
            append(self.path, digest(self.raw), [self.source],
                   candidate, self.source, "b" * 64, self.roster)

    def test_stale_writer_rejected(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_forged_archivist_signature_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify_record(raw=serialize(doc))

    def test_missing_archivist_signature_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify_record(raw=serialize(doc))

    def test_changed_recovery_classification_denied(self):
        doc = json.loads(self.raw)
        doc["classification"] = "EXACT_CANDIDATE_COMMITTED_NO_REISSUE"
        with self.assertRaises(EvidenceRejected):
            self.verify_record(raw=serialize(doc))

    def test_mutated_snapshot_rejected(self):
        # The complete historic SQLite snapshot must be retained unchanged.
        self.fx.fx.store_first()
        with self.assertRaises(EvidenceRejected):
            self.verify_record()

    def test_wrong_snapshot_pin_rejected(self):
        source = dict(self.source)
        source["independent_snapshot_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify_record(source=source)

    def test_mutated_recovery_row_rejected(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_recovery_history SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.source], self.roster)

    def test_deleted_recovery_row_rejected(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM comparison_recovery_history")
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.source], self.roster)

    def test_no_silent_reinitialize(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_noncanonical_recovery_attestation_rejected(self):
        with self.assertRaises(EvidenceRejected):
            self.verify_record(raw=self.raw + b" ")

    def test_competing_writers_only_one_commits(self):
        barrier = Barrier(2)
        def writer():
            barrier.wait(timeout=10)
            try:
                self.store()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: writer(), range(2)))
        self.assertEqual(sorted(results), [False, True])
        checked = inspect(self.path, digest(self.raw), 1,
                          [self.source], self.roster)
        self.assertEqual(checked["entries"], 1)

    def test_read_only_inspection_does_not_issue_receipt(self):
        self.store()
        inspect(self.path, digest(self.raw), 1, [self.source], self.roster)
        inspect(self.path, digest(self.raw), 1, [self.source], self.roster)
        self.assertEqual(self.fx.fx.rows(), 0)


if __name__ == "__main__":
    unittest.main()
