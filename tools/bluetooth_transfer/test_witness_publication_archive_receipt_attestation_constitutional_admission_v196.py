"""v19.6 real signed recipient admission and session custody regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_admission_v196 as admission
import test_witness_publication_archive_receipt_attestation_constitutional_transport_v195 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.TransportTests(methodName="test_real_encrypted_roundtrip")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"admission.sqlite"
        admission.initialize(self.path)
        self.common = dict(f.common,path=self.path,registry_id="8"*64,governors=self.roster)
        self.a = self.event(dict(head=ZERO,count=0),"ADMIT")
        self.r = self.reserve(self.a)

    def inputs(self,p,**changes):
        a = dict(self.common,head=p["head"],count=p["count"])
        a.update(changes)
        return a

    def event(self,p,action):
        return admission.recipient_event(path=self.path,registry_id="8"*64,governors=self.roster,
            trust=self.f.args["trust"],keys=self.keys,head=p["head"],count=p["count"],
            action=action,recipient=self.f.key.public_key())

    def reserve(self,p,**changes):
        return admission.reserve(**dict(self.inputs(p,**changes),keys=self.keys))

    def accept(self,p,i,**changes):
        a = dict(self.inputs(p),keys=self.keys,index=i,ciphertext=self.f.t["frames"][i])
        a.update(changes)
        return admission.accept(**a)

    def verify(self,p,**changes):
        return admission.progress(**self.inputs(p,**changes))

    def fill(self):
        p = self.r
        for i in reversed(range(len(self.f.t["frames"]))):
            p = self.accept(p,i)
        return p

    def test_real_completion_and_revocation(self):
        p = self.fill()
        done = admission.finalize(**self.inputs(p),keys=self.keys,
            recipient_keys=self.f.f.receive_keys,receipt_nonce="c"*64)
        revoked = self.event(done,"REVOKE")
        result = self.verify(revoked,receipt_nonce="c"*64)
        self.assertFalse(result["currently_active"])
        self.assertEqual(result["receipt_digest"],done["receipt_digest"])
        self.assertEqual(result["authorization"],"DENY")

    def test_duplicate_reservation_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve(self.r)

    def test_rewrapped_dossier_denied(self):
        t = admission.transport.create(self.f.b["bundle"],self.f.args,
            self.f.f.export_keys,self.f.key.public_key(),65536)
        with self.assertRaises(EvidenceRejected):
            self.reserve(self.r,header=t["header"],header_pin=t["header_pin"])

    def test_stale_anchor_denied(self):
        self.accept(self.r,0)
        with self.assertRaises(EvidenceRejected):
            self.accept(self.r,1)

    def test_duplicate_segment_idempotent(self):
        p = self.accept(self.r,0)
        self.assertEqual(self.accept(p,0)["head"],p["head"])

    def test_revocation_blocks_writes(self):
        p = self.event(self.r,"REVOKE")
        with self.assertRaises(EvidenceRejected):
            self.accept(p,0)
        with self.assertRaises(EvidenceRejected):
            self.event(p,"ADMIT")

    def test_deleted_segment_denied(self):
        p = self.accept(self.r,0)
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM admitted_segments")
        with self.assertRaises(EvidenceRejected):
            self.verify(p)

    def test_unanchored_segment_denied(self):
        with sqlite3.connect(self.path) as con:
            con.execute("INSERT INTO admitted_segments VALUES (?,?,?)",
                        (self.f.t["header_pin"],0,self.f.t["frames"][0]))
        with self.assertRaises(EvidenceRejected):
            self.verify(self.r)

    def test_old_writer_denied(self):
        with self.assertRaises(EvidenceRejected):
            admission.transport.accept(**dict(self.f.common,path=self.path),index=0,ciphertext=self.f.t["frames"][0])

    def test_governor_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(self.r,governors=self.f.args["trust"]["exporters"])

    def test_atomic_rollback(self):
        real = admission._replay
        def fail(*args):
            if args[-1]==self.r["count"]+1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(admission,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.accept(self.r,0)
        self.assertEqual(self.verify(self.r)["received"],0)

    def test_concurrent_writers_one_wins(self):
        def run(i):
            try:
                self.accept(self.r,i)
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(run,(0,1))),[False,True])

    def test_read_only(self):
        before = self.path.read_bytes()
        self.verify(self.r)
        self.assertEqual(self.path.read_bytes(),before)
