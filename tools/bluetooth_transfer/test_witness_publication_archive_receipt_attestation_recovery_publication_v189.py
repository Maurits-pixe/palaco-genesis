"""v18.9 recovery publication and quarantine continuity regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_recovery_publication_v189 as publication
import test_witness_publication_archive_receipt_attestation_progress_recovery_v188 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class RecoveryPublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.RecoveryTests(methodName="test_real_attestation_quarantine_retained")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.a = f.append()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"publication.sqlite"
        publication.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.common = dict(path=self.path,local=f.path,incident_path=f.f.path,
                           policy=f.f.policy,auditors=f.f.roster,reviewers=f.roster,
                           publishers=self.roster,publication_id="6"*64,
                           archive_head=f.incident["head"],archive_count=f.incident["count"])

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
                    prior_head=ZERO,prior_count=0,expected_recovery_digest=self.a["head"])
        args.update(changes)
        return publication.recover_receipt(**args)

    def test_real_publication_retains_quarantine(self):
        self.assertEqual(self.verify()["status"],"LOCAL_RECOVERY_AWAITS_PUBLICATION")
        receipt = self.publish()
        result = self.verify(receipt=receipt)
        self.assertEqual(result["status"],"VERIFIED_MATCHING_RECOVERY_PUBLICATION")
        self.assertTrue(result["quarantine"])
        self.assertEqual(result["authorization"],"DENY")

    def test_two_successors(self):
        a = self.publish()
        self.f.advance()
        b = self.f.append(self.a,nonce="c"*64)
        receipt = self.publish(b,a)
        self.assertEqual(self.verify(b,receipt)["published_count"],2)

    def test_lost_receipt_recovery(self):
        a = self.publish()
        before = self.path.read_bytes()
        self.assertEqual(self.recover()["receipt"],a["receipt"])
        self.assertEqual(self.path.read_bytes(),before)

    def test_wrong_expected_recovery_denied(self):
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.recover(expected_recovery_digest="3"*64)

    def test_stale_publication_pin_denied(self):
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_incident_deletion_denied(self):
        a = self.publish()
        with sqlite3.connect(self.f.f.path) as con:
            con.execute("DELETE FROM incidents")
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=a)

    def test_publication_ahead_quarantined(self):
        a = self.publish()
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM recovery_attestations")
        self.assertEqual(self.verify(dict(head=ZERO,count=0),a)["status"],
                         "QUARANTINE_RECOVERY_PUBLICATION_AHEAD")

    def test_conflicting_recovery_quarantined(self):
        a = self.publish()
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM recovery_attestations")
        fork = self.f.append(nonce="d"*64)
        self.assertEqual(self.verify(fork,a)["status"],"QUARANTINE_CONFLICTING_RECOVERY_PUBLICATIONS")
        with self.assertRaises(EvidenceRejected):
            self.publish(fork,a)

    def test_tampered_receipt_denied(self):
        a = self.publish()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_publications SET receipt=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=a)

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
        a = self.publish()
        before = tuple(p.read_bytes() for p in (self.path,self.f.path,self.f.f.path))
        self.verify(receipt=a)
        self.assertEqual(tuple(p.read_bytes() for p in (self.path,self.f.path,self.f.f.path)),before)
