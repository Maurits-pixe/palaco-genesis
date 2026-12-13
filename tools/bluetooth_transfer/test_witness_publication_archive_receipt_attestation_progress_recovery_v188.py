"""v18.8 independent historical recovery archive regression tests."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_progress_recovery_v188 as recovery
import test_witness_publication_archive_receipt_attestation_progress_quarantine_v187 as fixtures
from witness_continuity_v63 import public_id,serialize
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.QuarantineTests(methodName="test_real_archived_rollback")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.incident = f.append()
        f.restore()
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"recovery.sqlite"
        recovery.initialize(self.path)

    def append(self,prior=None,**changes):
        a = dict(path=self.path,incident_path=self.f.path,source=self.f.source,
                 auditors=self.f.roster,reviewers=self.roster,keys=self.keys,
                 archive_head=self.incident["head"],archive_count=self.incident["count"],
                 prior_head=ZERO if prior is None else prior["head"],
                 prior_count=0 if prior is None else prior["count"],nonce="b"*64)
        a.update(changes)
        return recovery.append(**a)

    def verify(self,result=None,**changes):
        a = dict(path=self.path,incident_path=self.f.path,policy=self.f.policy,
                 auditors=self.f.roster,reviewers=self.roster,archive_head=self.incident["head"],
                 archive_count=self.incident["count"],head=ZERO if result is None else result["head"],
                 count=0 if result is None else result["count"])
        a.update(changes)
        return recovery.inspect(**a)

    def advance(self):
        p = self.f.f.f.accept(1,self.f.p)
        receipt = self.f.f.publish(p,self.f.receipt)
        self.f.source.update(progress_head=p["progress_head"],progress_count=p["progress_count"],
                             receipt_head=receipt["receipt_head"],receipt_count=receipt["receipt_count"])

    def test_real_attestation_quarantine_retained(self):
        a = self.append()
        result = self.verify(a)
        self.assertTrue(result["quarantine"])
        self.assertTrue(result["complete_coverage"])
        self.assertEqual(result["authorization"],"DENY")

    def test_historical_replay_after_live_advance(self):
        a = self.append()
        self.advance()
        self.assertEqual(self.verify(a)["count"],1)
        b = self.append(a,nonce="c"*64)
        self.assertEqual(self.verify(b)["count"],2)

    def test_same_recovery_new_nonce_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,nonce="c"*64)

    def test_stale_recovery_pin_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_wrong_incident_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(archive_head="1"*64)

    def test_deleted_incident_denied(self):
        a = self.append()
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM incidents")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_reviewer_auditor_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(reviewers=self.f.roster,keys=self.f.keys)

    def test_reviewer_historical_device_overlap_denied(self):
        key = self.f.f.f.f.f.f.f.sender_key
        keys = (key,self.keys[0])
        roster = {public_id(k.public_key()):k.public_key() for k in keys}
        with self.assertRaises(EvidenceRejected):
            self.append(reviewers=roster,keys=keys)

    def test_unrecovered_state_denied(self):
        source = self.f.f.args(self.f.f.f.m,self.f.receipt)
        with sqlite3.connect(source["local"]) as con:
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")
        with self.assertRaises(EvidenceRejected):
            self.append(source=source)

    def test_snapshot_replacement_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_attestations SET local_snapshot=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_forged_signature_denied(self):
        a = self.append()
        doc = json.loads(a["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_attestations SET payload=?,record_digest=?",(raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.verify(dict(a,head=digest(raw)))

    def test_same_store_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.f.path)

    def test_post_insert_rollback(self):
        real = recovery._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(recovery,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.verify()["count"],0)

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
        before = (self.path.read_bytes(),self.f.path.read_bytes())
        self.verify(a)
        self.assertEqual((self.path.read_bytes(),self.f.path.read_bytes()),before)
