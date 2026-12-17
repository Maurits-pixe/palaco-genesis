"""v20.6 recovery ledger, publication and replay regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
import witness_publication_archive_receipt_attestation_constitutional_recovery_ledger_v206 as ledger
import test_witness_publication_archive_receipt_attestation_constitutional_tribunal_vault_v205 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.VaultTests(methodName="test_recovery_assessment_offline")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.v = f.append(f.f.append(reason_digest="b"*64))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"recovery.sqlite"
        self.external = Path(tmp.name)/"published.sqlite"
        ledger.initialize(self.path)
        ledger.initialize_publication(self.external)
        self.keys,self.roster = fixtures.fixtures.fixtures.fixtures.pair()
        self.common = dict(path=self.path,evidence=f.inputs(self.v),reviewers=f.reviewers,
                           ledger_id="3"*64)
        self.publication = dict(external=self.external,publishers=self.roster,publication_id="4"*64)

    def inputs(self,a=None,**changes):
        args = dict(self.common,head=ZERO if a is None else a["head"],
                    count=0 if a is None else a["count"])
        args.update(changes)
        return args

    def append(self,a=None,**changes):
        args = dict(self.inputs(a),keys=self.f.review_keys,proposal=b"proposal one",nonce="a"*64)
        args.update(changes)
        return ledger.append(**args)

    def pubargs(self,a,r=None,**changes):
        args = dict(self.inputs(a),**self.publication,
                    receipt_head=ZERO if r is None else r["receipt_head"],
                    receipt_count=0 if r is None else r["receipt_count"])
        args.update(changes)
        return args

    def publish(self,a,r=None,**changes):
        return ledger.publish(**self.pubargs(a,r,keys=self.keys,**changes))

    def verify(self,a=None,**changes):
        return ledger.inspect(**self.inputs(a,**changes))

    def external_verify(self,r,**changes):
        args = {k:v for k,v in self.common.items() if k!="path"}
        args.update(self.publication,receipt_head=r["receipt_head"],receipt_count=r["receipt_count"])
        args.update(changes)
        return ledger.inspect_publication(**args)

    def test_real_offline_roundtrip(self):
        self.f.remove_sources()
        a = self.append()
        b = self.append(a,proposal=b"proposal two",nonce="b"*64)
        r = self.publish(b)
        s = self.publish(b,r)
        self.assertEqual(ledger.reconcile(**self.pubargs(b,s))["status"],
                         "VERIFIED_MATCHING_RECOVERY_PUBLICATION")
        self.path.unlink()
        self.assertEqual(self.external_verify(s)["record_head"],b["head"])
        self.assertEqual(self.external_verify(s)["authorization"],"DENY")

    def test_duplicate_proposal_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,nonce="b"*64)

    def test_duplicate_nonce_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,proposal=b"proposal two")

    def test_stale_ledger_pin_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_tampered_proposal_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_assessments SET proposal=?", (b"tampered",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_tampered_assessment_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_assessments SET assessment=?", (b"{}",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_deleted_ledger_record_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM recovery_assessments")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_real_fork_detected(self):
        before = self.path.read_bytes()
        a = self.append()
        r = self.publish(a)
        self.path.write_bytes(before)
        fork = self.append(proposal=b"fork",nonce="b"*64)
        self.assertEqual(ledger.reconcile(**self.pubargs(fork,r))["status"],
                         "QUARANTINE_RECOVERY_HISTORY_FORK")
        with self.assertRaises(EvidenceRejected):
            self.publish(fork,r)

    def test_publication_ahead_detected(self):
        before = self.path.read_bytes()
        a = self.append()
        r = self.publish(a)
        self.path.write_bytes(before)
        self.assertEqual(ledger.reconcile(**self.pubargs(None,r))["status"],
                         "QUARANTINE_RECOVERY_PUBLICATION_AHEAD")

    def test_stale_publication_pin_denied(self):
        a = self.append()
        self.publish(a)
        with self.assertRaises(EvidenceRejected):
            self.publish(a)

    def test_tampered_publication_receipt_denied(self):
        r = self.publish(self.append())
        with sqlite3.connect(self.external) as con:
            con.execute("UPDATE recovery_publications SET receipt=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.external_verify(r)

    def test_reviewer_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(reviewers=self.f.roster,keys=self.f.keys)

    def test_publisher_overlap_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            ledger.publish(**self.pubargs(a,publishers=self.f.reviewers,keys=self.f.review_keys))

    def test_alias_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            ledger.reconcile(**self.pubargs(a,external=self.path))

    def test_atomic_rollback(self):
        real = ledger._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(ledger,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.verify()["count"],0)

    def test_publication_atomic_rollback(self):
        a = self.append()
        real = ledger._published
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(ledger,"_published",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.publish(a)
        self.assertEqual(ledger.reconcile(**self.pubargs(a))["published_count"],0)

    def test_concurrent_append_one_wins(self):
        def run():
            try:
                self.append()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_read_only(self):
        a = self.append()
        r = self.publish(a)
        before = self.path.read_bytes(),self.external.read_bytes()
        self.verify(a)
        self.external_verify(r)
        self.assertEqual(before,(self.path.read_bytes(),self.external.read_bytes()))
