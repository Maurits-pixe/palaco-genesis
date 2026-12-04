"""v12.1 independently pinned checkpoint succession / fork regressions."""
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_anchor_checkpoint_v120 import (
    RecoveryHistoryCheckpointTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_succession_v121 import (
    initialize, append, inspect, sign_receipt,
)


class RecoveryCheckpointSuccessionTests(unittest.TestCase):
    def setUp(self):
        fx = RecoveryHistoryCheckpointTests(methodName="test_empty_checkpoint")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.journal = self.root / "succession.sqlite"
        initialize(self.journal)
        # Each historical checkpoint must retain its own immutable journal
        # snapshot; never 'verify' an old checkpoint against the new live DB.
        historic_db = self.root / "historic-empty.sqlite"
        shutil.copy2(fx.fx.path, historic_db)
        self.witnesses = [Ed25519PrivateKey.generate() for _ in range(2)]
        roster = {public_id(k.public_key()): k.public_key()
                  for k in self.witnesses}
        self.genesis = {
            "checkpoint": fx.raw, "journal": historic_db,
            "journal_head": ZERO, "attempts": [],
            "initial_anchor": fx.fx.start,
            "witness": fx.witness.public_key(), "witnesses": roster,
            "witness_receipts": None,
        }
        self.sources = []
        self.head = ZERO

    def receipts(self, number, previous, source):
        checkpoint_hash = digest(source["checkpoint"])
        return [sign_receipt(number, previous, checkpoint_hash, k)
                for k in self.witnesses]

    def write(self, source, receipts=None, previous=None, sources=None):
        next_number = len(self.sources) + 1
        signed = self.receipts(next_number, self.head, source) if receipts is None else receipts
        return append(self.journal, self.head if previous is None else previous,
                      self.sources if sources is None else sources,
                      source, signed)

    def verify(self, head=None, count=None, sources=None):
        return inspect(self.journal, self.head if head is None else head,
                       len(self.sources) if count is None else count,
                       self.sources if sources is None else sources)

    def append_genesis(self):
        result = self.write(self.genesis)
        self.head = result["latest_digest"]
        self.sources.append(self.genesis)
        return result

    def second_checkpoint(self):
        fx = self.fx
        fx.add_one()
        checkpoint = fx.make(prior=digest(self.genesis["checkpoint"]))
        return {
            "checkpoint": checkpoint, "journal": fx.fx.path,
            "journal_head": fx.fx.head, "attempts": fx.proofs[:],
            "initial_anchor": fx.fx.start,
            "witness": fx.witness.public_key(),
            "witnesses": self.genesis["witnesses"],
            "witness_receipts": None,
        }

    def row_count(self):
        with sqlite3.connect(self.journal) as con:
            return con.execute("SELECT COUNT(*) FROM checkpoint_succession").fetchone()[0]

    def test_empty_succession(self):
        self.assertEqual(self.verify()["entries"], 0)

    def test_genesis_checkpoint_two_witnesses(self):
        self.append_genesis()
        result = self.verify()
        self.assertEqual(result["entries"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_two_successive_historical_checkpoints(self):
        self.append_genesis()
        second = self.second_checkpoint()
        result = self.write(second)
        self.head = result["latest_digest"]
        self.sources.append(second)
        self.assertEqual(self.verify()["entries"], 2)

    def test_stale_external_head_denied(self):
        self.append_genesis()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_expected_count_denied(self):
        self.append_genesis()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=2)

    def test_missing_independent_historical_source_denied(self):
        self.append_genesis()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=[])

    def test_duplicate_witness_denied(self):
        receipt = self.receipts(1, ZERO, self.genesis)[0]
        with self.assertRaises(EvidenceRejected):
            self.write(self.genesis, receipts=[receipt, receipt])

    def test_untrusted_witness_denied(self):
        outsider = Ed25519PrivateKey.generate()
        receipts = [self.receipts(1, ZERO, self.genesis)[0],
                    sign_receipt(1, ZERO, digest(self.genesis["checkpoint"]), outsider)]
        with self.assertRaises(EvidenceRejected):
            self.write(self.genesis, receipts=receipts)

    def test_missing_checkpoint_predecessor_denied(self):
        self.append_genesis()
        second = self.second_checkpoint()
        second["checkpoint"] = self.fx.make(prior=ZERO)
        with self.assertRaises(EvidenceRejected):
            self.write(second)

    def test_repeated_nonadvancing_checkpoint_denied(self):
        self.append_genesis()
        with self.assertRaises(EvidenceRejected):
            self.write(self.genesis)

    def test_stale_append_pin_denied_without_write(self):
        self.append_genesis()
        second = self.second_checkpoint()
        with self.assertRaises(EvidenceRejected):
            self.write(second, previous=ZERO)
        self.assertEqual(self.row_count(), 1)

    def test_missing_historical_db_event_denied(self):
        self.append_genesis()
        second = self.second_checkpoint()
        result = self.write(second)
        self.head = result["latest_digest"]
        self.sources.append(second)
        with sqlite3.connect(second["journal"]) as con:
            con.execute("DELETE FROM anchor_readback_attempts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_historical_event_denied(self):
        self.append_genesis()
        with sqlite3.connect(self.journal) as con:
            con.execute("UPDATE checkpoint_succession SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_checkpoint_event_denied(self):
        self.append_genesis()
        with sqlite3.connect(self.journal) as con:
            con.execute("DELETE FROM checkpoint_succession")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_untrusted_checkpoint_signer_denied(self):
        altered = {**self.genesis,
                   "witness": Ed25519PrivateKey.generate().public_key()}
        with self.assertRaises(EvidenceRejected):
            self.write(altered)

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.journal)


if __name__ == "__main__":
    unittest.main()
