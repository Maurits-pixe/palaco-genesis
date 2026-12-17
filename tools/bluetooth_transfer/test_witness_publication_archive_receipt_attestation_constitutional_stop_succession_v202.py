"""v20.2 real emergency witness rotation and historical stop regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_stop_succession_v202 as succession
import test_witness_publication_archive_receipt_attestation_constitutional_stop_publication_v201 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


def pair():
    keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
    return keys,{public_id(k.public_key()):k.public_key() for k in keys}


class SuccessionTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.StopPublicationTests(methodName="test_real_stop_publication")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"witnesses.sqlite"
        succession.initialize(self.path)
        a = f.args()
        self.runtime_head = a.pop("runtime_head")
        a["genesis"] = a.pop("witnesses")
        self.policy = dict(a,roster_id="4"*64)
        self.new_keys,self.new = pair()
        self.genesis = dict(head=ZERO,count=0)

    def inputs(self,r=None,**changes):
        a = dict(path=self.path,policy=self.policy,**(self.genesis if r is None else
                 {k:r[k] for k in ("head","count")}))
        a.update(changes)
        return a

    def rotate(self,r=None,receipt=None,**changes):
        a = dict(self.inputs(r),receipt_pin=ZERO if receipt is None else receipt["receipt_pin"],
                 runtime_head=self.runtime_head,old_keys=self.f.f.keys,
                 new_keys=self.new_keys,new_witnesses=self.new)
        a.update(changes)
        return succession.rotate(**a)

    def verify(self,r=None,receipt=None,**changes):
        return succession.inspect(**self.inputs(r,receipt_pin=ZERO if receipt is None else
                                  receipt["receipt_pin"],**changes))

    def stop(self,r=None,**changes):
        a = dict(self.inputs(r),receipt_pin=ZERO,runtime_head=self.runtime_head,
                 keys=self.new_keys if r else self.f.f.keys,reason_digest="a"*64)
        a.update(changes)
        return succession.emergency_stop(**a)

    def publish(self,s,r=None):
        return succession.publish_stop(**self.inputs(r),runtime_head=self.runtime_head,
                                        stop_pin=s["stop_pin"],keys=self.f.keys)

    def reserve(self,r=None,receipt=None,**changes):
        a = dict(self.inputs(r),receipt_pin=ZERO if receipt is None else receipt["receipt_pin"],
                 runtime_head=self.runtime_head,conflict_head=ZERO,conflict_count=0,
                 operation="RESERVE",parameters=dict(self.f.f.f.session,keys=self.f.f.f.gkeys))
        a.update(changes)
        return succession.dispatch(**a)

    def test_real_rotation_and_new_stop(self):
        r = self.rotate()
        self.assertEqual(self.verify(r)["current_witness_ids"],sorted(self.new))
        s = self.stop(r)
        p = self.publish(s,r)
        result = self.verify(r,p)
        self.assertTrue(result["stopped"])
        self.assertEqual(result["stop_generation"],1)

    def test_old_keys_cannot_issue_new_stop(self):
        r = self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.stop(r,keys=self.f.f.keys)

    def test_historical_stop_survives_rotation_and_rollback(self):
        before = self.f.local.read_bytes()
        s = self.stop()
        p = self.publish(s)
        r = self.rotate(receipt=p)
        self.assertEqual(self.verify(r,p)["stop_generation"],0)
        self.f.local.write_bytes(before)
        with self.assertRaisesRegex(EvidenceRejected,"historical published emergency stop"):
            self.reserve(r,p)

    def test_unpublished_stop_blocks_rotation(self):
        self.stop()
        with self.assertRaises(EvidenceRejected):
            self.rotate()

    def test_running_dispatch_after_rotation(self):
        r = self.rotate()
        self.assertEqual(self.reserve(r)["count"],2)

    def test_multiple_rotations(self):
        r = self.rotate()
        keys,roster = pair()
        q = self.rotate(r,old_keys=self.new_keys,new_keys=keys,new_witnesses=roster)
        result = self.verify(q)
        self.assertEqual(result["current_witness_ids"],sorted(roster))
        self.assertEqual(len(result["retired_witness_ids"]),4)

    def test_retired_keys_cannot_return(self):
        r = self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.rotate(r,old_keys=self.new_keys,new_keys=self.f.f.keys,
                        new_witnesses=self.f.f.roster)

    def test_outgoing_signature_required(self):
        with self.assertRaises(EvidenceRejected):
            self.rotate(old_keys=self.new_keys)

    def test_incoming_signature_required(self):
        with self.assertRaises(EvidenceRejected):
            self.rotate(new_keys=self.f.f.keys)

    def test_publisher_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.rotate(new_keys=self.f.keys,new_witnesses=self.f.roster)

    def test_stale_roster_pin_denied(self):
        self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.verify()
        with self.assertRaises(EvidenceRejected):
            self.reserve()

    def test_deleted_transition_denied(self):
        r = self.rotate()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM witness_successions")
        with self.assertRaises(EvidenceRejected):
            self.verify(r)

    def test_replaced_incoming_signature_denied(self):
        r = self.rotate()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE witness_successions SET incoming=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.verify(r)

    def test_wrong_migration_context_denied(self):
        r = self.rotate()
        with self.assertRaises(EvidenceRejected):
            self.verify(r,policy=dict(self.policy,migration_pin="9"*64))

    def test_atomic_rotation_rollback(self):
        real = succession._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(succession,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.rotate()
        self.assertEqual(self.verify()["count"],0)

    def test_read_only(self):
        r = self.rotate()
        before = self.path.read_bytes()
        self.verify(r)
        self.assertEqual(self.path.read_bytes(),before)
