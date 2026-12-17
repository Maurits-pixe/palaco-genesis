"""v20.5 offline vault and evidence-only recovery assessment regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_constitutional_tribunal_vault_v205 as vault
import test_witness_publication_archive_receipt_attestation_constitutional_lineage_tribunal_v204 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class VaultTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.TribunalTests(methodName="test_baseline_and_monotonic_checkpoint")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"vault.sqlite"
        vault.initialize(self.path)
        self.keys,self.roster = fixtures.fixtures.fixtures.pair()
        self.review_keys,self.reviewers = fixtures.fixtures.fixtures.pair()
        self.common = dict(path=self.path,tribunal_path=f.path,tribunal_roster=f.roster,
                           tribunal_id=f.base["tribunal_id"],custodians=self.roster,vault_id="1"*64)

    def inputs(self,prior=None,p=None,w=None,**changes):
        a = dict(self.common,source=self.f.f.args(p,w),
                 head=ZERO if prior is None else prior["head"],
                 count=0 if prior is None else prior["count"])
        a.update(changes)
        return a

    def append(self,checkpoint_record,prior=None,p=None,w=None,**changes):
        a = dict(self.inputs(prior,p,w),checkpoint=checkpoint_record["head"],keys=self.keys)
        a.update(changes)
        return vault.append(**a)

    def verify(self,prior=None,p=None,w=None,**changes):
        return vault.inspect(**self.inputs(prior,p,w,**changes))

    def remove_sources(self):
        for path in vault._paths(self.f.path,self.f.f.args()):
            path.unlink()

    def assess(self,a,**changes):
        args = dict(self.inputs(a),reviewers=self.reviewers,keys=self.review_keys,
                    proposal=b"evidence-only recovery proposal",nonce="a"*64)
        args.update(changes)
        return vault.attest_recovery(**args)

    def test_real_offline_rotated_sources(self):
        a = self.f.append()
        v = self.append(a)
        p = self.f.f.rotate()
        w = self.f.f.rotate_w(p)
        b = self.f.append(a,p,w)
        v2 = self.append(b,v,p,w)
        self.remove_sources()
        self.assertEqual(self.verify(v2)["classification"],"MONOTONIC_CHECKPOINT")

    def test_real_signed_fork_preserved(self):
        before = self.f.f.path.read_bytes()
        p = self.f.f.rotate()
        a = self.f.append(p=p)
        v = self.append(a,p=p)
        self.f.f.path.write_bytes(before)
        keys,roster = fixtures.fixtures.fixtures.pair()
        fork = self.f.f.rotate(new_keys=keys,new_publishers=roster)
        b = self.f.append(a,fork)
        v2 = self.append(b,v,fork)
        self.remove_sources()
        self.assertEqual(self.verify(v2)["classification"],"QUARANTINE_LINEAGE_ROLLBACK_OR_FORK")

    def test_historical_stop_survives_deleted_source(self):
        s = self.f.f.stop()
        r = self.f.f.publish(s)
        a = self.f.append(receipt=r)
        v = self.append(a)
        self.remove_sources()
        self.assertEqual(self.verify(v)["stop_receipt"],r["receipt_pin"])

    def test_recovery_assessment_offline(self):
        a = self.f.append(reason_digest="b"*64)
        v = self.append(a)
        self.remove_sources()
        r = self.assess(v)
        result = vault.verify_assessment(**self.inputs(v),reviewers=self.reviewers,
            proposal=b"evidence-only recovery proposal",nonce="a"*64,
            assessment=r["assessment"],assessment_pin=r["assessment_pin"])
        self.assertEqual(result["authorization"],"DENY")
        with self.assertRaises(EvidenceRejected):
            vault.verify_assessment(**self.inputs(v),reviewers=self.reviewers,
                proposal=b"changed proposal",nonce="a"*64,
                assessment=r["assessment"],assessment_pin=r["assessment_pin"])

    def test_assessment_requires_quarantine(self):
        v = self.append(self.f.append())
        with self.assertRaises(EvidenceRejected):
            self.assess(v)

    def test_assessment_role_overlap_denied(self):
        v = self.append(self.f.append(reason_digest="b"*64))
        with self.assertRaises(EvidenceRejected):
            self.assess(v,reviewers=self.roster,keys=self.keys)

    def test_skipped_checkpoint_denied(self):
        a = self.f.append()
        p = self.f.f.rotate()
        b = self.f.append(a,p)
        with self.assertRaises(EvidenceRejected):
            self.append(b,p=p)

    def test_source_pins_mismatch_denied(self):
        p = self.f.f.rotate()
        a = self.f.append(p=p)
        with self.assertRaises(EvidenceRejected):
            self.append(a)

    def test_duplicate_checkpoint_denied(self):
        a = self.f.append()
        v = self.append(a)
        with self.assertRaises(EvidenceRejected):
            self.append(a,v)

    def test_wrong_checkpoint_pin_denied(self):
        a = self.f.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,checkpoint="9"*64)

    def test_stale_vault_pin_denied(self):
        self.append(self.f.append())
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_evidence_denied(self):
        a = self.append(self.f.append())
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM tribunal_evidence")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_tampered_snapshot_denied(self):
        a = self.append(self.f.append())
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE tribunal_evidence SET publisher_store=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_custodian_overlap_denied(self):
        a = self.f.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,custodians=self.f.roster,keys=self.f.keys)

    def test_atomic_rollback(self):
        a = self.f.append()
        real = vault._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(vault,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append(a)
        self.assertEqual(self.verify()["count"],0)

    def test_read_only(self):
        a = self.append(self.f.append())
        before = self.path.read_bytes()
        self.verify(a)
        self.assertEqual(self.path.read_bytes(),before)
