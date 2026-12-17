"""v19.5 genuine encrypted constitutional dossier transfer regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_transport_v195 as transport
import test_witness_publication_archive_receipt_attestation_constitutional_export_v194 as fixtures
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class TransportTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.DossierTests(methodName="test_real_offline_roundtrip")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.b = f.create()
        self.key = X25519PrivateKey.generate()
        self.args = dict(bundle_pin=self.b["bundle_digest"],trust=f.trust,pins=f.pins,
                         nonce=f.nonce,recipient_pin=digest(transport._public(self.key.public_key())))
        self.t = transport.create(self.b["bundle"],self.args,f.export_keys,self.key.public_key(),65536)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"encrypted.sqlite"
        self.common = dict(path=self.path,header=self.t["header"],header_pin=self.t["header_pin"],
                           args=self.args,recipient_key=self.key)
        transport.initialize(**self.common)

    def accept(self,i,**changes):
        a = dict(self.common,index=i,ciphertext=self.t["frames"][i])
        a.update(changes)
        return transport.accept(**a)

    def fill(self):
        for i in reversed(range(len(self.t["frames"]))):
            self.accept(i)

    def finalize(self,**changes):
        a = dict(self.common,keys=self.f.receive_keys,receipt_nonce="d"*64)
        a.update(changes)
        return transport.finalize(**a)

    def verify(self,r,**changes):
        a = dict(self.common,receipt_pin=r["receipt_digest"],receipt_nonce="d"*64)
        a.update(changes)
        return transport.inspect_receipt(**a)

    def test_real_encrypted_roundtrip(self):
        self.fill()
        r = self.finalize()
        self.assertEqual(self.verify(r)["authorization"],"DENY")

    def test_resume_out_of_order(self):
        self.accept(1)
        self.assertIn(0,transport.progress(**self.common)["missing"])
        self.assertEqual(self.accept(1)["status"],"IDENTICAL_SEGMENT")
        self.fill()
        self.assertEqual(transport.progress(**self.common)["missing"],())

    def test_wrong_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.accept(0,recipient_key=X25519PrivateKey.generate())

    def test_wrong_recipient_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            transport.create(self.b["bundle"],dict(self.args,recipient_pin=ZERO),
                             self.f.export_keys,self.key.public_key())

    def test_wrong_header_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.accept(0,header_pin=ZERO)

    def test_tampered_ciphertext_denied(self):
        raw = self.t["frames"][0]
        with self.assertRaises(EvidenceRejected):
            self.accept(0,ciphertext=raw[:-1]+bytes([raw[-1]^1]))

    def test_segment_index_binding(self):
        with self.assertRaises(EvidenceRejected):
            self.accept(1,ciphertext=self.t["frames"][0])

    def test_cross_session_ciphertext_denied(self):
        t = transport.create(self.b["bundle"],self.args,self.f.export_keys,self.key.public_key(),65536)
        with self.assertRaises(EvidenceRejected):
            self.accept(0,ciphertext=t["frames"][0])

    def test_incomplete_completion_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.finalize()

    def test_wrong_receipt_signers_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.finalize(keys=self.f.export_keys)

    def test_duplicate_completion_denied(self):
        self.fill()
        self.finalize()
        with self.assertRaises(EvidenceRejected):
            self.finalize()
        with self.assertRaises(EvidenceRejected):
            self.accept(0)

    def test_deleted_ciphertext_denied(self):
        self.fill()
        r = self.finalize()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM segments WHERE segment_index=0")
        with self.assertRaises(EvidenceRejected):
            self.verify(r)

    def test_wrong_receipt_pin_denied(self):
        self.fill()
        r = self.finalize()
        with self.assertRaises(EvidenceRejected):
            self.verify(r,receipt_pin=ZERO)

    def test_duplicate_destination_denied(self):
        with self.assertRaises(EvidenceRejected):
            transport.initialize(**self.common)

    def test_failed_finalize_rolls_back(self):
        self.fill()
        with patch.object(transport,"_verify",side_effect=EvidenceRejected("injected")):
            with self.assertRaises(EvidenceRejected):
                self.finalize()
        self.assertFalse(transport.progress(**self.common)["unverified_completion_present"])

    def test_read_only(self):
        self.fill()
        r = self.finalize()
        before = self.path.read_bytes()
        self.verify(r)
        self.assertEqual(self.path.read_bytes(),before)
