"""v14.9 independently replayed fork incident archive and SQLite CAS tests."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_fork_incident_v148 import (
    SignedVerifiedForkIncidentTests,
)
from witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149 import (
    create_record, verify_record, initialize, inspect, append,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "a" * 64


class VerifiedForkIncidentArchiveTests(unittest.TestCase):
    def setUp(self):
        fx = SignedVerifiedForkIncidentTests(
            methodName="test_signed_real_fork_incident")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fork-incidents.sqlite"
        initialize(self.path)
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.original = {
            "raw": fx.raw, "independent_incident_digest": digest(fx.raw),
            "first": fx.first, "second": fx.second, "nonce": "f" * 64,
            "independently_trusted_witnesses": fx.roster}
        self.raw = self.sign()

    def sign(self, **changes):
        args = dict(original=self.original, sequence=1,
                    previous_digest=ZERO, nonce="f" * 64, archivists=self.keys)
        args.update(changes)
        return create_record(**args)

    def verify_record(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = dict(raw=signed, independent_record_digest=digest(signed),
                    original=self.original, sequence=1,
                    previous_digest=ZERO, nonce="f" * 64,
                    trusted_archivists=self.roster)
        args.update(changes)
        return verify_record(**args)

    def store(self, raw=None, **changes):
        args = dict(path=self.path, independently_pinned_prior_head=ZERO,
                    prior_original_sources=[], raw=self.raw if raw is None else raw,
                    original=self.original, nonce="f" * 64,
                    trusted_archivists=self.roster)
        args.update(changes)
        return append(**args)

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM checkpoint_fork_incidents").fetchone()[0]

    def test_signed_registry_event_rechecks_both_original_branches(self):
        result = self.verify_record()
        self.assertEqual(result["status"], "VERIFIED_PINNED_SIGNED_CHECKPOINT_FORK_RECORD")
        self.assertEqual(result["incident_digest"], digest(self.fx.raw))
        self.assertEqual(result["authorization"], "DENY")

    def test_atomic_registration_and_full_historical_replay(self):
        written = self.store()
        result = inspect(self.path, written["latest_digest"], 1,
                         [self.original], self.roster)
        self.assertEqual(result["entries"], 1)
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(self.rows(), 1)

    def test_empty_independently_anchored_history(self):
        self.assertEqual(inspect(self.path, ZERO, 0, [], self.roster)["entries"], 0)

    def test_wrong_external_head_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 1, [self.original], self.roster)

    def test_missing_original_fork_evidence_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [], self.roster)

    def test_repeated_original_incident_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()
        self.assertEqual(self.rows(), 1)

    def test_wrong_original_incident_pin_denied(self):
        altered = dict(self.original)
        altered["independent_incident_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify_record(original=altered)

    def test_missing_original_branch_denied(self):
        altered = dict(self.original)
        altered["second"] = {}
        with self.assertRaises(EvidenceRejected):
            self.verify_record(original=altered)

    def test_forged_one_ledger_archivist_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify_record(raw=serialize(changed))

    def test_changed_fork_pair_index_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE checkpoint_fork_incidents SET fork_pair_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.original], self.roster)

    def test_deleted_incident_row_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM checkpoint_fork_incidents")
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.original], self.roster)

    def test_duplicate_archivist_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(archivists=(self.keys[0], self.keys[0]))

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
            self.verify_record(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
