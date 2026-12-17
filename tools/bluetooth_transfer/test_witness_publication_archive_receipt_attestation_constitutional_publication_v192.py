"""v19.2 genuine constitutional finality publication regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_publication_v192 as publication
import test_witness_publication_archive_receipt_attestation_constitutional_ledger_v191 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class FinalityPublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.FinalityTests(methodName="test_real_finality")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.a = f.append()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"finality-publication.sqlite"
        publication.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.common = dict(path=self.path,local=f.path,state=f.f.state,council=f.f.roster,
                           witnesses=f.roster,publishers=self.roster,publication_id="5"*64)

    def args(self,a=None,receipt=None,**changes):
        a = self.a if a is None else a
        args = dict(self.common,head=a["head"],count=a["count"],
                    receipt_head=ZERO if receipt is None else receipt["receipt_head"],
                    receipt_count=0 if receipt is None else receipt["receipt_count"])
        args.update(changes)
        return args

    def publish(self,a=None,receipt=None,**changes):
        args = dict(self.args(a,receipt),keys=self.keys)
        args.update(changes)
        return publication.publish(**args)

    def verify(self,a=None,receipt=None,**changes):
        return publication.reconcile(**self.args(a,receipt,**changes))

    def recover(self,**changes):
        args = dict(self.common,head=self.a["head"],count=self.a["count"],
                    prior_head=ZERO,prior_count=0,expected_finality_digest=self.a["head"])
        args.update(changes)
        return publication.recover_receipt(**args)

    def advance(self):
        self.f.f.advance()
        cp = self.f.f.sign(previous=(self.f.cp["checkpoint"],self.f.cp["checkpoint_digest"]))
        return self.f.append(self.a,cp)

    def test_real_publication(self):
        self.assertEqual(self.verify()["status"],"LOCAL_FINALITY_AWAITS_PUBLICATION")
        receipt = self.publish()
        result = self.verify(receipt=receipt)
        self.assertEqual(result["status"],"VERIFIED_MATCHING_FINALITY_PUBLICATION")
        self.assertTrue(result["quarantine"])
        self.assertEqual(result["authorization"],"DENY")

    def test_successor(self):
        r = self.publish()
        b = self.advance()
        s = self.publish(b,r)
        self.assertEqual(self.verify(b,s)["published_count"],2)

    def test_lost_receipt(self):
        r = self.publish()
        before = self.path.read_bytes()
        self.assertEqual(self.recover()["receipt"],r["receipt"])
        self.assertEqual(self.path.read_bytes(),before)

    def test_wrong_expected_finality(self):
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.recover(expected_finality_digest="7"*64)

    def test_stale_publication_pin(self):
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_publication_ahead(self):
        r = self.publish()
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM constitutional_finality")
        self.assertEqual(self.verify(dict(head=ZERO,count=0),r)["status"],
                         "QUARANTINE_FINALITY_PUBLICATION_AHEAD")

    def test_coverage_incomplete(self):
        self.f.f.advance()
        self.assertEqual(self.verify()["status"],"QUARANTINE_MASTER_COVERAGE_INCOMPLETE")
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_conflicting_prefix_classification(self):
        self.assertEqual(publication._classify(("a",),("b",),True),
                         "QUARANTINE_CONFLICTING_FINALITY_PUBLICATIONS")

    def test_deleted_publication_denied(self):
        r = self.publish()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM finality_publications")
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=r)

    def test_replaced_checkpoint_denied(self):
        r = self.publish()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE finality_publications SET checkpoint=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=r)

    def test_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.publish(publishers=self.f.roster,keys=self.f.keys)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(path=self.f.path)

    def test_post_insert_rollback(self):
        real = publication._replay
        def fail(*args):
            if args[-1] == 1:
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
        self.assertEqual((self.path.read_bytes(),self.f.path.read_bytes()),before)
