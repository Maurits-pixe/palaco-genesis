"""v19.1 genuine constitutional finality ledger regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_ledger_v191 as ledger
import test_witness_publication_archive_receipt_attestation_constitutional_checkpoint_v190 as fixtures
from witness_continuity_v63 import public_id,serialize
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class FinalityTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.ConstitutionalTests(methodName="test_real_consolidation")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.cp = f.sign()
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"master.sqlite"
        ledger.initialize(self.path)

    def args(self):
        return dict(path=self.path,state=self.f.state,council=self.f.roster,witnesses=self.roster)

    def append(self,prior=None,cp=None,**changes):
        cp = self.cp if cp is None else cp
        args = dict(self.args(),keys=self.keys,prior_head=ZERO if prior is None else prior["head"],
                    prior_count=0 if prior is None else prior["count"],
                    checkpoint=cp["checkpoint"],checkpoint_pin=cp["checkpoint_digest"])
        args.update(changes)
        return ledger.append(**args)

    def verify(self,prior=None,**changes):
        args = dict(self.args(),head=ZERO if prior is None else prior["head"],
                    count=0 if prior is None else prior["count"])
        args.update(changes)
        return ledger.inspect(**args)

    def test_real_finality(self):
        a = self.append()
        result = self.verify(a)
        self.assertTrue(result["current_coverage"])
        self.assertTrue(result["quarantine"])
        self.assertEqual(result["authorization"],"DENY")

    def test_historical_successor(self):
        a = self.append()
        self.f.advance()
        self.assertFalse(self.verify(a)["current_coverage"])
        cp = self.f.sign(previous=(self.cp["checkpoint"],self.cp["checkpoint_digest"]))
        b = self.append(a,cp)
        self.assertTrue(self.verify(b)["current_coverage"])
        self.assertEqual(self.verify(b)["count"],2)

    def test_stale_master_anchor_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_duplicate_checkpoint_denied(self):
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a)

    def test_new_genesis_after_advance_denied(self):
        a = self.append()
        self.f.advance()
        cp = self.f.sign()
        with self.assertRaises(EvidenceRejected):
            self.append(a,cp)

    def test_stale_checkpoint_cannot_finalize(self):
        self.f.advance()
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_wrong_checkpoint_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(checkpoint_pin=ZERO)

    def test_council_witness_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(witnesses=self.f.roster,keys=self.f.keys)

    def test_source_alias_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.f.state["incident_path"])

    def test_deleted_record_denied(self):
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM constitutional_finality")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_forged_finality_denied(self):
        a = self.append()
        doc = json.loads(a["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE constitutional_finality SET finality=?,record_digest=?",(raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.verify(dict(a,head=digest(raw)))

    def test_post_insert_rollback(self):
        real = ledger._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(ledger,"_replay",side_effect=fail):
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
        before = self.path.read_bytes()
        self.verify(a)
        self.assertEqual(self.path.read_bytes(),before)
