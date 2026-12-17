"""v19.3 real constitutional incident evidence regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_conflicts_v193 as conflicts
import test_witness_publication_archive_receipt_attestation_constitutional_publication_v192 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class ConflictTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.FinalityPublicationTests(methodName="test_real_publication")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.receipt = f.publish()
        self.source = f.args(receipt=self.receipt)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"conflicts.sqlite"
        conflicts.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}

    def rollback(self):
        with sqlite3.connect(self.f.f.path) as con:
            self.saved = con.execute("SELECT * FROM constitutional_finality").fetchall()
            con.execute("DELETE FROM constitutional_finality")
        self.source.update(head=ZERO,count=0)

    def append(self,prior=None,**changes):
        args = dict(path=self.path,source=self.source,auditors=self.roster,keys=self.keys,
                    prior_head=ZERO if prior is None else prior["head"],
                    prior_count=0 if prior is None else prior["count"],nonce="a"*64)
        args.update(changes)
        return conflicts.append(**args)

    def verify(self,prior=None,**changes):
        args = dict(path=self.path,source=self.source,auditors=self.roster,
                    head=ZERO if prior is None else prior["head"],count=0 if prior is None else prior["count"])
        args.update(changes)
        return conflicts.inspect(**args)

    def test_real_publication_ahead(self):
        self.rollback()
        result = self.append()
        self.assertEqual(result["classification"],"QUARANTINE_FINALITY_PUBLICATION_AHEAD")
        self.assertTrue(self.verify(result)["quarantine"])

    def test_real_signed_fork(self):
        self.rollback()
        self.f.f.f.advance()
        cp = self.f.f.f.sign()
        fork = self.f.f.append(cp=cp)
        self.source.update(head=fork["head"],count=fork["count"])
        result = self.append()
        self.assertEqual(result["classification"],"QUARANTINE_CONFLICTING_FINALITY_PUBLICATIONS")
        self.verify(result)

    def test_matching_history_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_recovery_does_not_remove_incident(self):
        self.rollback()
        result = self.append()
        with sqlite3.connect(self.f.f.path) as con:
            con.executemany("INSERT INTO constitutional_finality VALUES (?,?,?,?,?)",self.saved)
        self.source.update(head=self.f.a["head"],count=self.f.a["count"])
        self.assertTrue(self.verify(result)["quarantine"])

    def test_duplicate_incident_denied(self):
        self.rollback()
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(result,nonce="b"*64)

    def test_stale_archive_pin_denied(self):
        self.rollback()
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_incident_denied(self):
        self.rollback()
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM constitutional_conflicts")
        with self.assertRaises(EvidenceRejected):
            self.verify(result)

    def test_replaced_chain_denied(self):
        self.rollback()
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE constitutional_conflicts SET published_chain=?", (b"[]",))
        with self.assertRaises(EvidenceRejected):
            self.verify(result)

    def test_auditor_overlap_denied(self):
        self.rollback()
        with self.assertRaises(EvidenceRejected):
            self.append(auditors=self.f.roster,keys=self.f.keys)

    def test_same_database_denied(self):
        self.rollback()
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.f.f.path)

    def test_atomic_rollback(self):
        self.rollback()
        real = conflicts._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(conflicts,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.verify()["count"],0)

    def test_read_only(self):
        self.rollback()
        result = self.append()
        before = self.path.read_bytes()
        self.verify(result)
        self.assertEqual(self.path.read_bytes(),before)
