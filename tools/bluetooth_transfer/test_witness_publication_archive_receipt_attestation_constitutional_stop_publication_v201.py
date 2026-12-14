"""v20.1 independent emergency stop receipt and rollback regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_stop_publication_v201 as publication
import test_witness_publication_archive_receipt_attestation_constitutional_safety_v200 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class StopPublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.SafetyTests(methodName="test_stop_read_only_inspection")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.local = f.f.f.local
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.external = Path(tmp.name)/"stop.sqlite"
        publication.initialize(self.external)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}

    def args(self,**changes):
        a = self.f.args()
        a.update(external=self.external,publishers=self.roster,publication_id="6"*64)
        a.update(changes)
        return a

    def publish(self,s,**changes):
        a = dict(self.args(),stop_pin=s["stop_pin"],keys=self.keys)
        a.update(changes)
        return publication.publish(**a)

    def verify(self,r=None,**changes):
        a = self.args()
        a.pop("runtime_head")
        a.update(receipt_pin=ZERO if r is None else r["receipt_pin"])
        a.update(changes)
        return publication.inspect_publication(**a)

    def reconcile(self,s=None,r=None):
        return publication.reconcile(**self.args(),stop_pin=ZERO if s is None else s["stop_pin"],
                                     receipt_pin=ZERO if r is None else r["receipt_pin"])

    def reserve(self,r=None,**changes):
        a = self.args(receipt_pin=ZERO if r is None else r["receipt_pin"],
                      conflict_head=ZERO,conflict_count=0,operation="RESERVE",
                      parameters=dict(self.f.f.session,keys=self.f.f.gkeys))
        a.update(changes)
        return publication.dispatch(**a)

    def test_real_stop_publication(self):
        s = self.f.stop()
        self.assertEqual(self.reconcile(s)["status"],"LOCAL_STOP_AWAITS_PUBLICATION")
        r = self.publish(s)
        self.assertTrue(self.verify(r)["stopped"])
        self.assertEqual(self.reconcile(s,r)["status"],"VERIFIED_MATCHING_STOP")

    def test_guarded_reservation_before_stop(self):
        self.assertEqual(self.reserve()["count"],2)

    def test_rollback_blocks_guarded_route(self):
        before = self.local.read_bytes()
        s = self.f.stop()
        r = self.publish(s)
        self.local.write_bytes(before)
        self.assertEqual(self.reconcile(None,r)["status"],
                         "QUARANTINE_PUBLISHED_STOP_LOCAL_ANCHOR_CONFLICT")
        with self.assertRaisesRegex(EvidenceRejected,"published emergency stop"):
            self.reserve(r)

    def test_stale_empty_pin_denied(self):
        s = self.f.stop()
        self.publish(s)
        with self.assertRaises(EvidenceRejected):
            self.reserve()

    def test_deleted_external_stop_denied(self):
        r = self.publish(self.f.stop())
        with sqlite3.connect(self.external) as con:
            con.execute("DELETE FROM stop_publication")
        with self.assertRaises(EvidenceRejected):
            self.verify(r)

    def test_duplicate_publication_denied(self):
        s = self.f.stop()
        self.publish(s)
        with self.assertRaises(EvidenceRejected):
            self.publish(s)

    def test_recover_lost_receipt(self):
        s = self.f.stop()
        r = self.publish(s)
        a = self.args()
        a.pop("runtime_head")
        before = self.external.read_bytes()
        restored = publication.recover_receipt(**a,expected_stop_pin=s["stop_pin"])
        self.assertEqual(restored["receipt_pin"],r["receipt_pin"])
        self.assertEqual(before,self.external.read_bytes())
        with self.assertRaises(EvidenceRejected):
            publication.recover_receipt(**a,expected_stop_pin="9"*64)

    def test_external_only_verification(self):
        r = self.publish(self.f.stop())
        self.local.unlink()
        self.assertTrue(self.verify(r)["stopped"])

    def test_wrong_migration_denied(self):
        r = self.publish(self.f.stop())
        with self.assertRaises(EvidenceRejected):
            self.verify(r,migration_pin="9"*64)

    def test_wrong_publisher_roster_denied(self):
        s = self.f.stop()
        with self.assertRaises(EvidenceRejected):
            self.publish(s,publishers=self.f.roster,keys=self.f.keys)

    def test_alias_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(external=self.local)

    def test_tampered_receipt_denied(self):
        r = self.publish(self.f.stop())
        with sqlite3.connect(self.external) as con:
            con.execute("UPDATE stop_publication SET receipt=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.verify(r)

    def test_failed_publication_atomic(self):
        s = self.f.stop()
        real = publication._replay
        def fail(*args):
            if args[-1]!=ZERO:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(publication,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.publish(s)
        self.assertFalse(self.verify()["stopped"])

    def test_unknown_operation_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve(operation="UNFREEZE")

    def test_read_only(self):
        r = self.publish(self.f.stop())
        before = self.external.read_bytes()
        self.verify(r)
        self.assertEqual(self.external.read_bytes(),before)
