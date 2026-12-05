"""v12.8 signed conflict archive succession tests: replay, custody and rollback."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_conflict_archive_v127 import (
    DualCustodianConflictArchiveTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_conflict_archive_succession_v128 import (
    initialize, append, inspect, sign_receipt,
)


class ConflictArchiveSuccessionTests(unittest.TestCase):
    def setUp(self):
        fx = DualCustodianConflictArchiveTests(
            methodName="test_valid_dual_signed_checkpoint")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "archive-v128.sqlite"
        initialize(self.path)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.source = {
            "checkpoint": fx.raw, "journal": fx.fx.path,
            "journal_head": fx.fx.head, "conflict_count": 1,
            "conflicts": fx.fx.sources,
            "previous_checkpoint": ZERO,
            "nonce": "a" * 64,
            "checkpoint_custodians": fx.keys,
            "receipt_custodians": roster,
        }
        self.sources = []
        self.head = ZERO

    def receipts(self, seq=1, predecessor=ZERO, raw=None):
        checkpoint = self.source["checkpoint"] if raw is None else raw
        return [sign_receipt(seq, predecessor, digest(checkpoint), k) for k in self.keys]

    def write(self, source=None, receipts=None, prior=None, sources=None):
        return append(self.path, self.head if prior is None else prior,
                      self.sources if sources is None else sources,
                      self.source if source is None else source,
                      self.receipts() if receipts is None else receipts)

    def verify(self, head=None, count=None, sources=None):
        return inspect(self.path, self.head if head is None else head,
                       len(self.sources) if count is None else count,
                       self.sources if sources is None else sources)

    def append_one(self):
        result = self.write()
        self.head = result["latest_digest"]
        self.sources.append(self.source)
        return result

    def count(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM conflict_archive_succession").fetchone()[0]

    def test_empty_ledger(self):
        self.assertEqual(self.verify()["entries"], 0)

    def test_signed_checkpoint_succession(self):
        result = self.append_one()
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(self.verify()["entries"], 1)
        self.assertEqual(self.verify()["latest_checkpoint"], digest(self.fx.raw))

    def test_repeated_same_checkpoint_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(2, self.head))
        self.assertEqual(self.count(), 1)

    def test_missing_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts()[:1])

    def test_duplicate_custodian_denied(self):
        single = self.receipts()[0]
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=[single, single])

    def test_untrusted_custodian_denied(self):
        outsider = Ed25519PrivateKey.generate()
        changed = [self.receipts()[0],
                   sign_receipt(1, ZERO, digest(self.fx.raw), outsider)]
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=changed)

    def test_wrong_custodian_predecessor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(predecessor="f" * 64))

    def test_altered_checkpoint_denied(self):
        source = {**self.source, "checkpoint": self.fx.raw + b" "}
        with self.assertRaises(EvidenceRejected):
            self.write(source=source)

    def test_stale_independent_history_pin(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_history_count(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=2)

    def test_missing_historical_source(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=[])

    def test_deleted_historical_record(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM conflict_archive_succession")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_historical_record(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE conflict_archive_succession SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_wrong_independent_archive_source_pin(self):
        changed = {**self.source, "journal_head": ZERO}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_wrong_previous_checkpoint(self):
        changed = {**self.source, "previous_checkpoint": "f" * 64}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_wrong_historical_custody_roster(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        stranger = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.fx.keys)
        changed.pop(next(iter(changed)))
        changed[public_id(stranger)] = stranger
        with self.assertRaises(EvidenceRejected):
            self.write(source={**self.source, "checkpoint_custodians": changed})

    def test_stale_append_pin(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(prior=ZERO, sources=self.sources)

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
