"""v18.0 real encrypted transfer with offline replay and durable completion."""
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
import witness_publication_archive_receipt_attestation_segmented_transfer_v180 as transfer
import test_witness_publication_archive_receipt_attestation_recovery_bundle_v179 as fixtures
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class SegmentedTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.PortableTests(methodName="test_real_offline_roundtrip")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        raw = f.create()
        self.args = dict(f.args,bundle_pin=digest(raw))
        self.secret = secrets.token_bytes(32)
        self.header,self.frames = transfer.create(raw,self.args,f.export_keys,self.secret,4096)
        self.pin = digest(self.header)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"transfer.sqlite"
        transfer.initialize(self.path,self.header,self.pin,self.args)

    def inputs(self,**changes):
        args = dict(path=self.path,header=self.header,header_pin=self.pin,
                    args=self.args,secret=self.secret)
        args.update(changes)
        return args

    def accept(self,index,**changes):
        args = dict(self.inputs(),index=index,ciphertext=self.frames[index])
        args.update(changes)
        return transfer.accept(**args)

    def progress(self,**changes):
        return transfer.progress(**self.inputs(**changes))

    def fill(self):
        for i in reversed(range(len(self.frames))):
            self.accept(i)

    def finalize(self,**changes):
        args = dict(self.inputs(),keys=self.f.receive_keys,receipt_nonce="b"*64)
        args.update(changes)
        return transfer.finalize(**args)

    def inspect(self,pin,**changes):
        args = dict(self.inputs(),receipt_pin=pin,receipt_nonce="b"*64)
        args.update(changes)
        return transfer.inspect_receipt(**args)

    def test_out_of_order_resume_and_final_receipt(self):
        self.accept(1)
        self.assertNotIn(1,self.progress()["missing"])
        for i in self.progress()["missing"]:
            self.accept(i)
        result = self.finalize()
        self.assertTrue(self.inspect(result["receipt_digest"])["quarantine"])
        self.assertEqual(self.inspect(result["receipt_digest"])["authorization"],"DENY")

    def test_identical_duplicate_idempotent(self):
        self.accept(0)
        self.assertEqual(self.accept(0)["status"],"IDENTICAL_SEGMENT_ALREADY_STORED")
        self.assertEqual(self.progress()["received"],1)

    def test_wrong_secret(self):
        with self.assertRaises(EvidenceRejected):
            self.accept(0,secret=secrets.token_bytes(32))

    def test_swapped_segment(self):
        with self.assertRaises(EvidenceRejected):
            self.accept(0,ciphertext=self.frames[1])

    def test_modified_ciphertext(self):
        bad = bytearray(self.frames[0])
        bad[0] ^= 1
        with self.assertRaises(EvidenceRejected):
            self.accept(0,ciphertext=bytes(bad))
        self.assertEqual(self.progress()["received"],0)

    def test_other_transfer_segment_denied(self):
        raw = self.f.create()
        args = dict(self.args,bundle_pin=digest(raw))
        _,frames = transfer.create(raw,args,self.f.export_keys,self.secret,4096)
        with self.assertRaises(EvidenceRejected):
            self.accept(0,ciphertext=frames[0])

    def test_missing_segments_no_completion(self):
        self.accept(0)
        with self.assertRaises(EvidenceRejected):
            self.finalize()
        self.assertFalse(self.progress()["completion_record_present"])

    def test_wrong_header_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.progress(header_pin=ZERO)

    def test_bool_index_denied(self):
        with self.assertRaises(EvidenceRejected):
            transfer.accept(**self.inputs(),index=False,ciphertext=self.frames[0])

    def test_concurrent_duplicate(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _:self.accept(0)["status"],range(2)))
        self.assertEqual(set(outcomes),{"ENCRYPTED_SEGMENT_COMMITTED","IDENTICAL_SEGMENT_ALREADY_STORED"})

    def test_corrupted_stored_ciphertext(self):
        self.accept(0)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE segments SET ciphertext=zeroblob(length(ciphertext))")
        with self.assertRaises(EvidenceRejected):
            self.progress()

    def test_wrong_recipient_keys(self):
        self.fill()
        with self.assertRaises(EvidenceRejected):
            self.finalize(keys=self.f.export_keys)

    def test_receipt_nonce_and_pin(self):
        self.fill()
        result = self.finalize()
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["receipt_digest"],receipt_nonce="c"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(ZERO)

    def test_completed_transfer_cannot_change(self):
        self.fill()
        self.finalize()
        with self.assertRaises(EvidenceRejected):
            self.accept(0)
        with self.assertRaises(EvidenceRejected):
            self.finalize()

    def test_failed_replay_does_not_complete(self):
        self.fill()
        with patch.object(transfer.bundle,"verify",side_effect=EvidenceRejected("injected")):
            with self.assertRaises(EvidenceRejected):
                self.finalize()
        self.assertFalse(self.progress()["completion_record_present"])

    def test_read_only_receipt_replay(self):
        self.fill()
        result = self.finalize()
        before = self.path.read_bytes()
        self.inspect(result["receipt_digest"])
        self.assertEqual(self.path.read_bytes(),before)
