"""v19.7 recipient registry publication and fork regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_admission_publication_v197 as publication
import test_witness_publication_archive_receipt_attestation_constitutional_admission_v196 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class AdmissionPublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.AdmissionTests(methodName="test_read_only")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"publication.sqlite"
        publication.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.common = dict(path=self.path,local=f.path,registry_id=f.common["registry_id"],
                           governors=f.roster,trust=f.f.args["trust"],publishers=self.roster,
                           publication_id="7"*64)

    def args(self,p=None,receipt=None,**changes):
        p = self.f.r if p is None else p
        a = dict(self.common,head=p["head"],count=p["count"],
                 receipt_head=ZERO if receipt is None else receipt["receipt_head"],
                 receipt_count=0 if receipt is None else receipt["receipt_count"])
        a.update(changes)
        return a

    def publish(self,p=None,receipt=None,**changes):
        a = dict(self.args(p,receipt),keys=self.keys)
        a.update(changes)
        return publication.publish(**a)

    def verify(self,p=None,receipt=None,**changes):
        return publication.reconcile(**self.args(p,receipt,**changes))

    def publish_all(self,p):
        receipt = None
        for _ in range(p["count"]):
            receipt = self.publish(p,receipt)
        return receipt

    def external(self,receipt):
        a = {k:v for k,v in self.common.items() if k!="local"}
        return publication.inspect_publication(**a,receipt_head=receipt["receipt_head"],
                                               receipt_count=receipt["receipt_count"])

    def test_real_admission_reservation_publication(self):
        self.assertEqual(self.verify()["status"],"LOCAL_ADMISSION_AWAITS_PUBLICATION")
        r = self.publish_all(self.f.r)
        self.assertEqual(self.verify(receipt=r)["status"],"VERIFIED_MATCHING_ADMISSION_PUBLICATION")
        self.assertEqual(self.external(r)["reserved_sessions"],1)
        self.assertEqual(self.external(r)["authorization"],"DENY")

    def test_revocation_remains_in_published_history(self):
        p = self.f.event(self.f.r,"REVOKE")
        r = self.publish_all(p)
        result = self.external(r)
        self.assertEqual(result["revoked_recipients"],1)
        self.assertEqual(result["active_recipients"],0)

    def test_lost_receipt_recovery(self):
        r = self.publish()
        a = dict(self.common,head=self.f.r["head"],count=self.f.r["count"],
                 prior_head=ZERO,prior_count=0,expected_event_digest=self.f.a["head"])
        before = self.path.read_bytes()
        restored = publication.recover_receipt(**a)
        self.assertEqual(restored["receipt"],r["receipt"])
        self.assertEqual(self.path.read_bytes(),before)
        with self.assertRaises(EvidenceRejected):
            publication.recover_receipt(**dict(a,expected_event_digest="9"*64))

    def test_real_signed_fork_detected(self):
        before = self.f.path.read_bytes()
        p = self.f.accept(self.f.r,0)
        r = self.publish_all(p)
        self.f.path.write_bytes(before)
        fork = self.f.accept(self.f.r,1)
        self.assertEqual(self.verify(fork,r)["status"],"QUARANTINE_CONFLICTING_ADMISSION_HISTORIES")
        with self.assertRaises(EvidenceRejected):
            self.publish(fork,r)

    def test_publication_ahead(self):
        before = self.f.path.read_bytes()
        p = self.f.accept(self.f.r,0)
        r = self.publish_all(p)
        self.f.path.write_bytes(before)
        self.assertEqual(self.verify(self.f.r,r)["status"],"QUARANTINE_ADMISSION_PUBLICATION_AHEAD")

    def test_stale_publication_pin_denied(self):
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_stale_local_pin_denied(self):
        self.f.accept(self.f.r,0)
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_deleted_publication_denied(self):
        r = self.publish()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM admission_publications")
        with self.assertRaises(EvidenceRejected):
            self.external(r)

    def test_replaced_event_denied(self):
        r = self.publish()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE admission_publications SET event=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.external(r)

    def test_independent_publication_without_local_store(self):
        r = self.publish_all(self.f.r)
        self.f.path.unlink()
        self.assertEqual(self.external(r)["reserved_sessions"],1)

    def test_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.publish(publishers=self.f.roster,keys=self.f.keys)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(path=self.f.path)

    def test_atomic_rollback(self):
        real = publication._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(publication,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.publish()
        self.assertEqual(self.verify()["published_count"],0)

    def test_concurrent_publication_one_wins(self):
        def run():
            try:
                self.publish()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_read_only(self):
        r = self.publish()
        before = (self.path.read_bytes(),self.f.path.read_bytes())
        self.verify(receipt=r)
        self.external(r)
        self.assertEqual((self.path.read_bytes(),self.f.path.read_bytes()),before)
