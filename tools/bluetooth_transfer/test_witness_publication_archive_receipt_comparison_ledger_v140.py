"""v14.0 SQLite comparison ledger transaction, anti-replay and CAS regressions."""
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest
from pathlib import Path

from test_witness_publication_archive_receipt_comparison_receipts_v139 import (
    DualWitnessedHistoricalComparisonTests,
)
from witness_publication_archive_receipt_comparison_ledger_v140 import (
    append, initialize, inspect, connect,
)
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "f" * 64


class DurableComparisonLedgerTests(unittest.TestCase):
    def setUp(self):
        fx = DualWitnessedHistoricalComparisonTests(
            methodName="test_signed_comparison_reverified")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.fx = fx
        self.path = Path(folder.name) / "comparisons.sqlite"
        initialize(self.path)
        self.evidence = {"first": fx.first, "second": fx.second, "nonce": NONCE}
        self.head = ZERO
        self.sources = []

    def store(self, receipt=None, source=None, head=None, sources=None):
        return append(
            self.path, self.head if head is None else head,
            self.sources if sources is None else sources,
            self.fx.raw if receipt is None else receipt,
            self.evidence if source is None else source,
            self.fx.roster)

    def verify(self, head=None, sources=None, count=None):
        return inspect(self.path, self.head if head is None else head,
                       len(self.sources) if count is None else count,
                       self.sources if sources is None else sources,
                       self.fx.roster)

    def store_first(self):
        result = self.store()
        self.head = result["latest_digest"]
        self.sources.append(self.evidence)
        return result

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM comparison_receipts").fetchone()[0]

    def test_empty_independently_anchored_ledger(self):
        self.assertEqual(self.verify()["entries"], 0)

    def test_atomic_first_receipt_and_independent_replay(self):
        written = self.store_first()
        self.assertEqual(written["authorization"], "DENY")
        self.assertEqual(written["status"], "LOCAL_COMPARISON_RECEIPT_REQUIRES_INDEPENDENT_ANCHOR")
        self.assertEqual(self.verify()["status"], "VERIFIED_PINNED_LOCAL_COMPARISON_LEDGER")
        self.assertEqual(self.rows(), 1)

    def test_preexisting_ledger_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_stale_high_water_denied(self):
        self.store_first()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_high_water_count_denied(self):
        self.store_first()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=0)

    def test_missing_independent_history_sources_denied(self):
        self.store_first()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=[])

    def test_stale_writer_rejected_without_new_row(self):
        self.store_first()
        with self.assertRaises(EvidenceRejected):
            self.store(head=ZERO, sources=[])
        self.assertEqual(self.rows(), 1)

    def test_duplicate_ordered_pair_denied(self):
        self.store_first()
        second = self.fx.sign(sequence=2, previous_digest=self.head, nonce="b" * 64)
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=second, source={
                "first": self.fx.first, "second": self.fx.second, "nonce": "b" * 64})
        self.assertEqual(self.rows(), 1)

    def test_duplicate_nonce_denied(self):
        self.store_first()
        second = self.fx.sign(sequence=2, previous_digest=self.head, nonce=NONCE)
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=second)
        self.assertEqual(self.rows(), 1)

    def test_forged_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=b"{}")
        self.assertEqual(self.rows(), 0)

    def test_wrong_predecessor_denied(self):
        altered = self.fx.sign(previous_digest="a" * 64)
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=altered)
        self.assertEqual(self.rows(), 0)

    def test_wrong_signed_sequence_denied(self):
        altered = self.fx.sign(sequence=2)
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=altered)
        self.assertEqual(self.rows(), 0)

    def test_substituted_source_denied(self):
        altered = dict(self.evidence)
        altered["nonce"] = "b" * 64
        with self.assertRaises(EvidenceRejected):
            self.store(source=altered)
        self.assertEqual(self.rows(), 0)

    def test_missing_receipt_row_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM comparison_receipts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_receipt_payload_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_receipts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_receipt_hash_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_receipts SET receipt_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_pair_index_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_receipts SET pair_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_nonce_index_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_receipts SET nonce=?", ("b" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_prior_index_denied(self):
        self.store_first()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE comparison_receipts SET prior_digest=?", (ZERO.replace("0","a"),))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_untrusted_custodians_denied(self):
        outsider = dict(self.fx.roster)
        outsider.pop(next(iter(outsider)))
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 0, [], outsider)

    def test_failed_transaction_does_not_change_archive(self):
        with self.assertRaises(EvidenceRejected):
            self.store(receipt=b"invalid")
        self.assertEqual(self.verify()["entries"], 0)

    def test_two_concurrent_writers_only_one_commits(self):
        barrier = Barrier(2)

        def writer():
            barrier.wait(timeout=10)
            try:
                result = append(self.path, ZERO, [], self.fx.raw,
                                self.evidence, self.fx.roster)
                return result["authorization"] == "DENY"
            except EvidenceRejected:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: writer(), range(2)))
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(outcomes.count(False), 1)
        self.assertEqual(self.rows(), 1)
        checked = inspect(self.path, digest(self.fx.raw), 1,
                          [self.evidence], self.fx.roster)
        self.assertEqual(checked["entries"], 1)

    def test_database_symlink_refused(self):
        link = self.path.parent / "link.sqlite"
        link.symlink_to(self.path)
        with self.assertRaises(EvidenceRejected):
            connect(link)


if __name__ == "__main__":
    unittest.main()
