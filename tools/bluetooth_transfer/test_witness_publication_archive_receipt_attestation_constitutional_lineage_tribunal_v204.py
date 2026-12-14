"""v20.4 tribunal checkpoint, compromise and signed fork regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_constitutional_lineage_tribunal_v204 as tribunal
import test_witness_publication_archive_receipt_attestation_constitutional_publisher_succession_v203 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class TribunalTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.PublisherSuccessionTests(methodName="test_dual_rotation_and_new_stop")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"tribunal.sqlite"
        tribunal.initialize(self.path)
        self.keys,self.roster = fixtures.fixtures.pair()
        self.base = dict(path=self.path,tribunal=self.roster,tribunal_id="2"*64)

    def inputs(self,prior=None,p=None,w=None,**changes):
        a = dict(self.base,source=self.f.args(p,w),
                 head=ZERO if prior is None else prior["head"],
                 count=0 if prior is None else prior["count"])
        a.update(changes)
        return a

    def append(self,prior=None,p=None,w=None,receipt=None,**changes):
        a = dict(self.inputs(prior,p,w),keys=self.keys,
                 receipt_pin=ZERO if receipt is None else receipt["receipt_pin"])
        a.update(changes)
        return tribunal.append(**a)

    def verify(self,prior=None,p=None,w=None,**changes):
        return tribunal.inspect(**self.inputs(prior,p,w,**changes))

    def reserve(self,prior=None,p=None,w=None,receipt=None):
        runtime = self.f.f.f.f.f
        return tribunal.dispatch(**self.inputs(prior,p,w),
             receipt_pin=ZERO if receipt is None else receipt["receipt_pin"],
             runtime_head=self.f.runtime_head,conflict_head=ZERO,conflict_count=0,
             operation="RESERVE",parameters=dict(runtime.session,keys=runtime.gkeys))

    def test_baseline_and_monotonic_checkpoint(self):
        a = self.append()
        p = self.f.rotate()
        w = self.f.rotate_w(p)
        b = self.append(a,p,w)
        self.assertEqual(self.verify(b,p,w)["classification"],"MONOTONIC_CHECKPOINT")
        self.assertEqual(self.verify(b,p,w)["authorization"],"DENY")

    def test_guarded_dispatch_requires_checkpoint(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve()
        a = self.append()
        self.assertEqual(self.reserve(a)["count"],2)

    def test_new_rotation_requires_checkpoint(self):
        a = self.append()
        p = self.f.rotate()
        with self.assertRaises(EvidenceRejected):
            self.reserve(a,p)

    def test_real_signed_publisher_fork(self):
        before = self.f.path.read_bytes()
        p = self.f.rotate()
        a = self.append(p=p)
        self.f.path.write_bytes(before)
        keys,roster = fixtures.fixtures.pair()
        fork = self.f.rotate(new_keys=keys,new_publishers=roster)
        b = self.append(a,fork)
        self.assertEqual(b["classification"],"QUARANTINE_LINEAGE_ROLLBACK_OR_FORK")
        self.assertTrue(self.verify(b,fork)["permanently_quarantined"])
        with self.assertRaises(EvidenceRejected):
            self.reserve(b,fork)

    def test_rollback_to_genesis_detected(self):
        before = self.f.path.read_bytes()
        p = self.f.rotate()
        a = self.append(p=p)
        self.f.path.write_bytes(before)
        b = self.append(a)
        self.assertTrue(self.verify(b)["permanently_quarantined"])

    def test_reported_compromise_is_permanent(self):
        a = self.append(reason_digest="a"*64)
        self.assertEqual(a["classification"],"QUARANTINE_REPORTED_COMPROMISE")
        with self.assertRaises(EvidenceRejected):
            self.reserve(a)
        with self.assertRaises(EvidenceRejected):
            self.append(a)

    def test_published_stop_cannot_disappear(self):
        s = self.f.stop()
        r = self.f.publish(s)
        a = self.append(receipt=r)
        with self.assertRaises(EvidenceRejected):
            self.reserve(a,receipt=r)
        with sqlite3.connect(self.f.f.policy["external"]) as con:
            con.execute("DELETE FROM stop_publication")
        b = self.append(a)
        self.assertEqual(b["classification"],"QUARANTINE_STOP_RECEIPT_CONFLICT")

    def test_duplicate_checkpoint_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a)

    def test_stale_checkpoint_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_checkpoint_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM tribunal_checkpoints")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_tampered_history_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE tribunal_checkpoints SET witness_tips=?", (b"[]",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_historical_role_overlap_denied(self):
        p = self.f.rotate()
        with self.assertRaises(EvidenceRejected):
            self.append(p=p,tribunal=self.f.roster,keys=self.f.keys)

    def test_wrong_signers_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(keys=self.f.keys)

    def test_atomic_rollback(self):
        real = tribunal._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(tribunal,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.verify()["count"],0)

    def test_read_only_historical_inspection(self):
        a = self.append()
        self.f.path.unlink()
        self.f.f.path.unlink()
        before = self.path.read_bytes()
        self.assertEqual(self.verify(a)["classification"],"BASELINE_CHECKPOINT")
        self.assertEqual(self.path.read_bytes(),before)
