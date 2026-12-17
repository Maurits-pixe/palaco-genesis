"""v18.6 real interrupted commit publication and reconciliation regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_progress_publication_v186 as publication
import test_witness_publication_archive_receipt_attestation_anchored_writes_v185 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class PublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.AnchoredWritesTests(methodName="test_identical_duplicate_idempotent")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"publication.sqlite"
        publication.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.common = dict(f.common,publishers=self.roster,publication_id="8"*64,
                           migration_pin=f.m["migration_pin"])
        self.common["local"] = self.common.pop("path")
        self.common["path"] = self.path

    def args(self,p=None,receipt=None,**changes):
        p = self.f.m if p is None else p
        a = dict(self.common,head=self.f.r["head"],count=self.f.r["count"],
                 progress_head=p["progress_head"],progress_count=p["progress_count"],
                 receipt_head=ZERO if receipt is None else receipt["receipt_head"],
                 receipt_count=0 if receipt is None else receipt["receipt_count"])
        a.update(changes)
        return a

    def publish(self,p,receipt=None,**changes):
        return publication.publish(**dict(self.args(p,receipt,**changes),keys=self.keys))

    def reconcile(self,p=None,receipt=None,**changes):
        return publication.reconcile(**self.args(p,receipt,**changes))

    def recover(self,p,receipt=None,**changes):
        a = {k:v for k,v in self.common.items() if k != "local"}
        a.update(prior_head=ZERO if receipt is None else receipt["receipt_head"],
                 prior_count=0 if receipt is None else receipt["receipt_count"],
                 expected_progress_digest=p["progress_head"])
        a.update(changes)
        return publication.recover_receipt(**a)

    def test_genesis_matching(self):
        self.assertEqual(self.reconcile()["status"],"VERIFIED_MATCHING_PROGRESS_PUBLICATION")

    def test_local_commit_recovery(self):
        p = self.f.accept(0)
        self.assertEqual(self.reconcile(p)["status"],"LOCAL_COMMIT_AWAITS_PUBLICATION")
        receipt = self.publish(p)
        self.assertEqual(self.reconcile(p,receipt)["status"],"VERIFIED_MATCHING_PROGRESS_PUBLICATION")

    def test_multiple_pending_deltas_publish_in_order(self):
        p = self.f.accept(0)
        q = self.f.accept(1,p)
        a = self.publish(q)
        self.assertEqual(a["progress_digest"],p["progress_head"])
        b = self.publish(q,a)
        self.assertEqual(b["progress_digest"],q["progress_head"])
        self.assertEqual(self.reconcile(q,b)["status"],"VERIFIED_MATCHING_PROGRESS_PUBLICATION")

    def test_lost_receipt_recovery_read_only(self):
        p = self.f.accept(0)
        receipt = self.publish(p)
        before = self.path.read_bytes()
        restored = self.recover(p)
        self.assertEqual(restored["receipt"],receipt["receipt"])
        self.assertEqual(self.path.read_bytes(),before)

    def test_wrong_expected_delta_denied(self):
        p = self.f.accept(0)
        self.publish(p)
        with self.assertRaises(EvidenceRejected):
            self.recover(p,expected_progress_digest="7"*64)

    def test_stale_publication_pin_denied(self):
        p = self.f.accept(0)
        self.publish(p)
        with self.assertRaises(EvidenceRejected):
            self.publish(p)

    def test_no_uncommitted_publication(self):
        with self.assertRaises(EvidenceRejected):
            self.publish(self.f.m)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reconcile(path=self.common["local"])

    def test_publisher_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reconcile(publishers=self.common["witnesses"])

    def test_deleted_publication_denied(self):
        p = self.f.accept(0)
        receipt = self.publish(p)
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM progress_publications")
        with self.assertRaises(EvidenceRejected):
            self.reconcile(p,receipt)

    def test_tampered_delta_denied(self):
        p = self.f.accept(0)
        receipt = self.publish(p)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE progress_publications SET delta=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.reconcile(p,receipt)

    def test_publication_ahead_quarantined(self):
        p = self.f.accept(0)
        receipt = self.publish(p)
        with sqlite3.connect(self.common["local"]) as con:
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")
        self.assertEqual(self.reconcile(self.f.m,receipt)["status"],"QUARANTINE_PUBLICATION_AHEAD")

    def test_conflicting_local_branch_quarantined(self):
        p = self.f.accept(0)
        receipt = self.publish(p)
        with sqlite3.connect(self.common["local"]) as con:
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")
        fork = self.f.accept(1)
        self.assertEqual(self.reconcile(fork,receipt)["status"],"QUARANTINE_CONFLICTING_PROGRESS_HISTORIES")
        with self.assertRaises(EvidenceRejected):
            self.publish(fork,receipt)

    def test_post_insert_rollback(self):
        p = self.f.accept(0)
        real = publication._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(publication,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.publish(p)
        self.assertEqual(self.reconcile(p)["published_count"],0)

    def test_concurrent_publication_one_wins(self):
        p = self.f.accept(0)
        def run():
            try:
                self.publish(p)
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])
