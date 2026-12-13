"""v18.5 atomic progress ledger and mandatory anchored write regressions."""
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_anchored_writes_v185 as ledger
import test_witness_publication_archive_receipt_attestation_progress_anchors_v184 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class AnchoredWritesTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.ProgressTests(methodName="test_signed_migration")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.r = f.r
        self.common = f.common
        self.m = ledger.migrate(**self.common,keys=f.keys,head=self.r["head"],count=self.r["count"],
                                proof=f.m["proof"],proof_pin=f.m["proof_digest"])

    def args(self,p=None,**changes):
        p = self.m if p is None else p
        a = dict(self.common,head=self.r["head"],count=self.r["count"],
                 migration_pin=self.m["migration_pin"],progress_head=p["progress_head"],
                 progress_count=p["progress_count"],context=self.r["context"])
        a.update(changes)
        return a

    def accept(self,index,p=None,**changes):
        a = dict(self.args(p),keys=self.f.keys,index=index,ciphertext=self.f.f.f.frames[index])
        a.update(changes)
        return ledger.accept(**a)

    def verify(self,p=None,**changes):
        return ledger.progress(**self.args(p,**changes))

    def fill(self):
        p = self.m
        for i in reversed(range(len(self.f.f.f.frames))):
            p = self.accept(i,p)
        return p

    def revoke(self,p):
        return ledger.device_event(**self.common,keys=self.f.f.f.keys,
            prior_head=self.r["head"],prior_count=self.r["count"],nonce="d"*64,
            action="REVOKE",device=self.f.f.f.f.receiver,migration_pin=self.m["migration_pin"],
            progress_head=p["progress_head"],progress_count=p["progress_count"])

    def test_real_completion_and_historical_read_after_revocation(self):
        p = self.fill()
        done = ledger.finalize(**self.args(p),keys=self.f.keys,
                   recipient_keys=self.f.f.f.f.f.receive_keys,receipt_nonce="e"*64)
        revoked = self.revoke(done)
        result = self.verify(done,head=revoked["head"],count=revoked["count"],receipt_nonce="e"*64)
        self.assertFalse(result["currently_active"])
        self.assertEqual(result["receipt_digest"],done["receipt_digest"])
        self.assertEqual(result["authorization"],"DENY")

    def test_old_writer_frozen(self):
        with self.assertRaises(EvidenceRejected):
            self.f.accept(0)
        with self.assertRaises(EvidenceRejected):
            self.f.anchor()

    def test_stale_progress_pin_denied(self):
        self.accept(0)
        with self.assertRaises(EvidenceRejected):
            self.accept(1)

    def test_identical_duplicate_idempotent(self):
        p = self.accept(0)
        self.assertEqual(self.accept(0,p)["progress_head"],p["progress_head"])

    def test_deleted_anchored_segment_denied(self):
        p = self.accept(0)
        with sqlite3.connect(self.f.f.f.path) as con:
            con.execute("DELETE FROM reserved_segments")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)
        with self.assertRaises(EvidenceRejected):
            self.accept(1,p)

    def test_unanchored_segment_denied(self):
        with sqlite3.connect(self.f.f.f.path) as con:
            con.execute("INSERT INTO reserved_segments VALUES (?,?,?)",
                        (self.r["context"]["session"].transcript,0,self.f.f.f.frames[0]))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_wrong_migration_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(migration_pin=ZERO)

    def test_checkpoint_deleted_denied(self):
        p = self.accept(0)
        with sqlite3.connect(self.f.f.f.path) as con:
            con.execute("DELETE FROM progress_deltas")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)

    def test_atomic_rollback(self):
        real = ledger._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(ledger,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.accept(0)
        self.assertEqual(self.verify()["received"],0)

    def test_concurrent_writers_one_wins(self):
        def run(i):
            try:
                self.accept(i)
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(run,(0,1))),[False,True])

    def test_revocation_blocks_new_segment(self):
        p = self.accept(0)
        revoked = self.revoke(p)
        with self.assertRaises(EvidenceRejected):
            self.accept(1,p,head=revoked["head"],count=revoked["count"])

    def test_read_only(self):
        p = self.accept(0)
        before = self.f.f.f.path.read_bytes()
        self.verify(p)
        self.assertEqual(self.f.f.f.path.read_bytes(),before)


class MigrationTests(unittest.TestCase):
    def test_nonempty_legacy_denied_without_data_loss(self):
        f = fixtures.ProgressTests(methodName="test_signed_migration")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.accept(0)
        with self.assertRaises(EvidenceRejected):
            ledger.migrate(**f.common,keys=f.keys,head=f.r["head"],count=f.r["count"],
                           proof=f.m["proof"],proof_pin=f.m["proof_digest"])
        self.assertEqual(f.anchor()["received"],1)
