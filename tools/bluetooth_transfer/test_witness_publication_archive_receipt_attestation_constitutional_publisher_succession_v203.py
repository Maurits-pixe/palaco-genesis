"""v20.3 dual lineage, offline stop and historical receipt regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_constitutional_publisher_succession_v203 as succession
import test_witness_publication_archive_receipt_attestation_constitutional_stop_succession_v202 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class PublisherSuccessionTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.SuccessionTests(methodName="test_real_rotation_and_new_stop")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"publishers.sqlite"
        succession.initialize(self.path)
        self.keys,self.roster = fixtures.pair()
        self.common = dict(path=self.path,witness_path=f.path,policy=f.policy,publisher_id="3"*64,
                           head=ZERO,count=0,witness_head=ZERO,witness_count=0)
        self.runtime_head = f.runtime_head

    def args(self,p=None,w=None,**changes):
        a = dict(self.common)
        if p:
            a.update(head=p["head"],count=p["count"])
        if w:
            a.update(witness_head=w["head"],witness_count=w["count"])
        a.update(changes)
        return a

    def rotate(self,p=None,w=None,receipt=None,**changes):
        a = dict(self.args(p,w),receipt_pin=ZERO if receipt is None else receipt["receipt_pin"],
                 runtime_head=self.runtime_head,old_keys=self.f.f.keys,
                 new_keys=self.keys,new_publishers=self.roster)
        a.update(changes)
        return succession.rotate_publishers(**a)

    def rotate_w(self,p=None,w=None,receipt=None,**changes):
        a = dict(self.args(p,w),receipt_pin=ZERO if receipt is None else receipt["receipt_pin"],
                 runtime_head=self.runtime_head,old_keys=self.f.f.f.keys,
                 new_keys=self.f.new_keys,new_witnesses=self.f.new)
        a.update(changes)
        return succession.rotate_witnesses(**a)

    def verify(self,p=None,w=None,receipt=None,**changes):
        return succession.inspect(**self.args(p,w,receipt_pin=ZERO if receipt is None else
                                               receipt["receipt_pin"],**changes))

    def stop(self,p=None,w=None,**changes):
        a = dict(self.args(p,w),receipt_pin=ZERO,runtime_head=self.runtime_head,
                 keys=self.f.new_keys if w else self.f.f.f.keys,reason_digest="a"*64)
        a.update(changes)
        return succession.offline_stop(**a)

    def publish(self,s,p=None,w=None,**changes):
        a = dict(self.args(p,w),runtime_head=self.runtime_head,stop_pin=s["stop_pin"],
                 keys=self.keys if p else self.f.f.keys)
        a.update(changes)
        return succession.publish_stop(**a)

    def reserve(self,p=None,w=None,receipt=None):
        return succession.dispatch(**self.args(p,w),receipt_pin=ZERO if receipt is None else
             receipt["receipt_pin"],runtime_head=self.runtime_head,conflict_head=ZERO,conflict_count=0,
             operation="RESERVE",parameters=dict(self.f.f.f.f.session,keys=self.f.f.f.f.gkeys))

    def test_dual_rotation_and_new_stop(self):
        p = self.rotate()
        w = self.rotate_w(p)
        s = self.stop(p,w)
        r = self.publish(s,p,w)
        result = self.verify(p,w,r)
        self.assertEqual((result["stop_witness_generation"],result["stop_publisher_generation"]),(1,1))
        self.assertEqual(result["authorization"],"DENY")

    def test_offline_stop_after_rotation_without_publication(self):
        p = self.rotate()
        w = self.rotate_w(p)
        self.f.policy["external"].unlink()
        self.f.policy["path"].unlink()
        self.f.policy["source"]["path"].unlink()
        self.assertNotEqual(self.stop(p,w)["stop_pin"],ZERO)

    def test_old_witness_cannot_stop_after_rotation(self):
        w = self.rotate_w()
        with self.assertRaises(EvidenceRejected):
            self.stop(w=w,keys=self.f.f.f.keys)

    def test_old_publisher_cannot_publish(self):
        p = self.rotate()
        s = self.stop(p)
        with self.assertRaises(EvidenceRejected):
            self.publish(s,p,keys=self.f.f.keys)

    def test_historical_stop_survives_both_rotations(self):
        before = self.f.f.local.read_bytes()
        s = self.stop()
        r = self.publish(s)
        p = self.rotate(receipt=r)
        w = self.rotate_w(p,receipt=r)
        self.assertEqual(self.verify(p,w,r)["stop_publisher_generation"],0)
        self.f.f.local.write_bytes(before)
        with self.assertRaisesRegex(EvidenceRejected,"historical published emergency stop"):
            self.reserve(p,w,r)

    def test_bound_stop_cannot_disappear(self):
        r = self.publish(self.stop())
        p = self.rotate(receipt=r)
        with sqlite3.connect(self.f.policy["external"]) as con:
            con.execute("DELETE FROM stop_publication")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)

    def test_running_dispatch_after_rotations(self):
        p = self.rotate()
        w = self.rotate_w(p)
        self.assertEqual(self.reserve(p,w)["count"],2)

    def test_publisher_cannot_reuse_historical_witness(self):
        w = self.rotate_w()
        with self.assertRaises(EvidenceRejected):
            self.rotate(w=w,new_keys=self.f.f.f.keys,new_publishers=self.f.f.f.roster)

    def test_witness_cannot_reuse_publisher(self):
        p = self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.rotate_w(p,new_keys=self.keys,new_witnesses=self.roster)

    def test_retired_publisher_cannot_return(self):
        p = self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.rotate(p,old_keys=self.keys,new_keys=self.f.f.keys,new_publishers=self.f.f.roster)

    def test_stale_publisher_pin_denied(self):
        self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_witness_prefix_denied(self):
        w = self.rotate_w()
        p = self.rotate(w=w)
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM witness_successions")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)

    def test_unpublished_local_stop_blocks_rotation(self):
        self.stop()
        with self.assertRaises(EvidenceRejected):
            self.rotate()

    def test_incoming_signature_required(self):
        with self.assertRaises(EvidenceRejected):
            self.rotate(new_keys=self.f.f.keys)

    def test_deleted_publisher_transition_denied(self):
        p = self.rotate()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM publisher_successions")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)

    def test_atomic_rotation_rollback(self):
        real = succession._replay
        def fail(*args):
            if args[5]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(succession,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.rotate()
        self.assertEqual(self.verify()["count"],0)

    def test_read_only(self):
        p = self.rotate()
        before = self.path.read_bytes()
        self.verify(p)
        self.assertEqual(before,self.path.read_bytes())
