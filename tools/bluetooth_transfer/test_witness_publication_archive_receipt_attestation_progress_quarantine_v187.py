"""v18.7 durable archive and snapshot recovery regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_progress_quarantine_v187 as quarantine
import test_witness_publication_archive_receipt_attestation_progress_publication_v186 as fixtures
from witness_continuity_v63 import public_id,serialize
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.PublicationTests(methodName="test_genesis_matching")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.p = f.f.accept(0)
        self.receipt = f.publish(self.p)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"quarantine.sqlite"
        quarantine.initialize(self.path)
        self.source = f.args(f.f.m,self.receipt)
        self.policy = {k:self.source[k] for k in quarantine.POLICY}
        with sqlite3.connect(self.source["local"]) as con:
            self.saved_segments = con.execute("SELECT * FROM reserved_segments").fetchall()
            self.saved_deltas = con.execute("SELECT * FROM progress_deltas").fetchall()
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")

    def append(self,**changes):
        args = dict(path=self.path,source=self.source,auditors=self.roster,keys=self.keys,
                    prior_head=ZERO,prior_count=0,nonce="a"*64)
        args.update(changes)
        return quarantine.append(**args)

    def verify(self,result=None,**changes):
        args = dict(path=self.path,policy=self.policy,auditors=self.roster,
                    head=ZERO if result is None else result["head"],
                    count=0 if result is None else result["count"])
        args.update(changes)
        return quarantine.inspect(**args)

    def restore(self):
        with sqlite3.connect(self.source["local"]) as con:
            con.executemany("INSERT INTO reserved_segments VALUES (?,?,?)",self.saved_segments)
            con.executemany("INSERT INTO progress_deltas VALUES (?,?,?)",self.saved_deltas)
        self.source.update(progress_head=self.p["progress_head"],progress_count=self.p["progress_count"])

    def test_real_archived_rollback(self):
        result = self.append()
        self.assertTrue(self.verify(result)["quarantine"])
        self.assertEqual(json.loads(result["record"])["classification"],"QUARANTINE_PUBLICATION_AHEAD")

    def test_matching_history_rejected(self):
        self.restore()
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_real_archived_fork(self):
        fork = self.f.f.accept(1)
        self.source.update(progress_head=fork["progress_head"],progress_count=fork["progress_count"])
        result = self.append()
        self.assertEqual(json.loads(result["record"])["classification"],
                         "QUARANTINE_CONFLICTING_PROGRESS_HISTORIES")
        self.verify(result)

    def test_recovery_keeps_archive(self):
        result = self.append()
        self.restore()
        assessment = quarantine.assess_recovery(self.path,self.source,self.roster,
                                                result["head"],result["count"])
        self.assertTrue(assessment["quarantine"])
        self.assertEqual(assessment["authorization"],"DENY")
        self.assertTrue(self.verify(result)["quarantine"])

    def test_unrecovered_incident_denied(self):
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            quarantine.assess_recovery(self.path,self.source,self.roster,result["head"],1)

    def test_duplicate_incident_new_nonce_denied(self):
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(prior_head=result["head"],prior_count=1,nonce="b"*64)

    def test_stale_archive_pin_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_snapshot_replacement_denied(self):
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE incidents SET local_snapshot=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.verify(result)

    def test_deleted_record_denied(self):
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM incidents")
        with self.assertRaises(EvidenceRejected):
            self.verify(result)

    def test_forged_signature_denied(self):
        result = self.append()
        doc = json.loads(result["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE incidents SET payload=?,record_digest=?",(raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.verify(dict(result,head=digest(raw)))

    def test_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(auditors=self.f.roster,keys=self.f.keys)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.source["local"])

    def test_post_insert_rollback(self):
        real = quarantine._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(quarantine,"_replay",side_effect=fail):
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
        result = self.append()
        before = self.path.read_bytes()
        self.verify(result)
        self.assertEqual(self.path.read_bytes(),before)
