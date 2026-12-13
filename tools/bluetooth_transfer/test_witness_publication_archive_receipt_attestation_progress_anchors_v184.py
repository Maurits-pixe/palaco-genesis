"""v18.4 real signed migration and transfer progress regressions."""
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_progress_anchors_v184 as progress
import test_witness_publication_archive_receipt_attestation_admission_gate_v183 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class ProgressTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.AdmissionGateTests(methodName="test_real_full_transfer")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.common = dict(f.common,witnesses=self.roster)
        self.m = progress.migrate(**self.common,keys=self.keys,
                                  head=f.prior["head"],count=f.prior["count"])
        self.r = f.reserve()

    def inputs(self,**changes):
        args = dict(self.common,head=self.r["head"],count=self.r["count"],
                    proof=self.m["proof"],proof_pin=self.m["proof_digest"],context=self.r["context"])
        args.update(changes)
        return args

    def anchor(self,**changes):
        args = dict(self.inputs(),keys=self.keys)
        args.update(changes)
        return progress.checkpoint(**args)

    def verify(self,a,**changes):
        args = dict(self.inputs(),checkpoint=a["checkpoint"],
                    checkpoint_pin=a["checkpoint_digest"],manifest=a["manifest"])
        args.update(changes)
        return progress.inspect(**args)

    def accept(self,i):
        return progress.gate.accept(**self.f.inputs(self.r),index=i,ciphertext=self.f.f.frames[i])

    def test_signed_migration(self):
        self.assertEqual(progress.inspect_migration(**self.common,head=self.r["head"],
            count=self.r["count"],proof=self.m["proof"],proof_pin=self.m["proof_digest"])
            ["authorization"],"DENY")

    def test_progress_append_out_of_order(self):
        self.accept(1)
        a = self.anchor()
        self.accept(0)
        b = self.anchor(previous=(a["checkpoint"],a["checkpoint_digest"],a["manifest"]))
        self.assertEqual(self.verify(b)["anchored_received"],2)
        self.assertEqual(self.verify(a)["current_received"],2)

    def test_deleted_anchored_segment_denied(self):
        self.accept(0)
        a = self.anchor()
        with sqlite3.connect(self.f.f.path) as con:
            con.execute("DELETE FROM reserved_segments")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)
        with self.assertRaises(EvidenceRejected):
            self.anchor(previous=(a["checkpoint"],a["checkpoint_digest"],a["manifest"]))

    def test_wrong_migration_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.anchor(proof_pin=ZERO)

    def test_wrong_manifest_denied(self):
        self.accept(0)
        a = self.anchor()
        with self.assertRaises(EvidenceRejected):
            self.verify(a,manifest=b"[]")

    def test_wrong_checkpoint_pin_denied(self):
        a = self.anchor()
        with self.assertRaises(EvidenceRejected):
            self.verify(a,checkpoint_pin=ZERO)

    def test_no_progress_denied(self):
        a = self.anchor()
        with self.assertRaises(EvidenceRejected):
            self.anchor(previous=(a["checkpoint"],a["checkpoint_digest"],a["manifest"]))

    def test_historical_receipt_after_revocation(self):
        self.f.fill(self.r)
        receipt = progress.gate.finalize(**self.f.inputs(self.r),keys=self.f.f.f.f.receive_keys,
                                         receipt_nonce="e"*64)
        a = self.anchor(receipt_nonce="e"*64)
        revoked = self.f.revoke(self.r)
        result = self.verify(a,head=revoked["head"],count=revoked["count"],receipt_nonce="e"*64)
        self.assertFalse(result["currently_active"])
        self.assertEqual(result["receipt_digest"],receipt["receipt_digest"])
        self.assertEqual(result["authorization"],"DENY")
        with self.assertRaises(EvidenceRejected):
            self.anchor(head=revoked["head"],count=revoked["count"],receipt_nonce="e"*64)

    def test_deleted_completion_denied(self):
        self.f.fill(self.r)
        progress.gate.finalize(**self.f.inputs(self.r),keys=self.f.f.f.f.receive_keys,
                               receipt_nonce="e"*64)
        a = self.anchor(receipt_nonce="e"*64)
        with sqlite3.connect(self.f.f.path) as con:
            con.execute("DELETE FROM reserved_completion")
        with self.assertRaises(EvidenceRejected):
            self.verify(a,receipt_nonce="e"*64)

    def test_stale_registry_pin_denied(self):
        a = self.anchor()
        self.f.revoke(self.r)
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_witness_governor_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.anchor(keys=self.f.f.keys,witnesses=self.f.f.roster)

    def test_read_only(self):
        self.accept(0)
        a = self.anchor()
        before = self.f.f.path.read_bytes()
        self.verify(a)
        self.assertEqual(self.f.f.path.read_bytes(),before)
