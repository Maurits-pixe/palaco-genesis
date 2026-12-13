"""v18.3 integrated admission gate regression tests."""
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_admission_gate_v183 as gate
import test_witness_publication_archive_receipt_attestation_device_registry_v182 as fixtures
from witness_handoff_lineage_v79 import digest
from verify_scm_ci_incident import EvidenceRejected


class AdmissionGateTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.DeviceRegistryTests(methodName="test_admission_and_registration")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.common = f.common
        self.prior = f.second

    def migrate(self,prior=None):
        p = self.prior if prior is None else prior
        return gate.migrate(**self.common,head=p["head"],count=p["count"])

    def reserve(self,prior=None,**changes):
        p = self.prior if prior is None else prior
        f = self.f
        e = f.f
        args = dict(self.common,keys=f.keys,prior_head=p["head"],prior_count=p["count"],
                    nonce="c"*64,args=e.args,offer_raw=e.offer,answer_raw=e.answer,
                    finish_raw=f.final,ephemeral=e.b,sender=e.sender,receiver_key=e.receiver_key,
                    header=f.header,header_pin=digest(f.header),binding=f.binding)
        args.update(changes)
        return gate.reserve(**args)

    def inputs(self,r,**changes):
        args = dict(self.common,head=r["head"],count=r["count"],context=r["context"])
        args.update(changes)
        return args

    def revoke(self,r):
        return gate.device_event(**self.common,keys=self.f.keys,prior_head=r["head"],
            prior_count=r["count"],nonce="d"*64,action="REVOKE",device=self.f.f.receiver)

    def fill(self,r):
        for i,raw in enumerate(self.f.frames):
            gate.accept(**self.inputs(r),index=i,ciphertext=raw)

    def test_real_full_transfer(self):
        self.migrate()
        r = self.reserve()
        self.fill(r)
        self.assertEqual(gate.progress(**self.inputs(r))["missing"],())
        result = gate.finalize(**self.inputs(r),keys=self.f.f.f.receive_keys,receipt_nonce="e"*64)
        self.assertEqual(gate.inspect_receipt(**self.inputs(r),receipt_pin=result["receipt_digest"],
                          receipt_nonce="e"*64)["authorization"],"DENY")

    def test_legacy_registry_frozen(self):
        self.migrate()
        with self.assertRaises(EvidenceRejected):
            self.f.register()
        with self.assertRaises(EvidenceRejected):
            self.f.inspect(self.prior)

    def test_unmigrated_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve()

    def test_old_consumed_session_not_reserved(self):
        old = self.f.register()
        self.migrate(old)
        with self.assertRaises(EvidenceRejected):
            gate.accept(**self.inputs(old),index=0,ciphertext=self.f.frames[0])
        with self.assertRaises(EvidenceRejected):
            self.reserve(old,nonce="f"*64)

    def test_duplicate_reservation_denied(self):
        self.migrate()
        r = self.reserve()
        with self.assertRaises(EvidenceRejected):
            self.reserve(r,nonce="f"*64)

    def test_revocation_blocks_segment_even_with_current_pin(self):
        self.migrate()
        r = self.reserve()
        revoked = self.revoke(r)
        for p in (r,dict(revoked,context=r["context"])):
            with self.assertRaises(EvidenceRejected):
                gate.accept(**self.inputs(p),index=0,ciphertext=self.f.frames[0])

    def test_revocation_blocks_completion(self):
        self.migrate()
        r = self.reserve()
        self.fill(r)
        revoked = self.revoke(r)
        with self.assertRaises(EvidenceRejected):
            gate.finalize(**self.inputs(dict(revoked,context=r["context"])),
                          keys=self.f.f.f.receive_keys,receipt_nonce="e"*64)

    def test_concurrent_reservations_one_wins(self):
        self.migrate()
        def run():
            try:
                self.reserve()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_revocation_and_segment_serialized(self):
        self.migrate()
        r = self.reserve()
        def write():
            try:
                gate.accept(**self.inputs(r),index=0,ciphertext=self.f.frames[0])
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            segment = pool.submit(write)
            revoke = pool.submit(self.revoke,r)
            accepted = segment.result()
            revoked = revoke.result()
        with sqlite3.connect(self.f.path) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM reserved_segments").fetchone()[0],
                             int(accepted))
        with self.assertRaises(EvidenceRejected):
            gate.accept(**self.inputs(dict(revoked,context=r["context"])),
                        index=0,ciphertext=self.f.frames[0])

    def test_migration_rollback(self):
        with patch.object(gate,"_replay",side_effect=EvidenceRejected("injected")):
            with self.assertRaises(EvidenceRejected):
                self.migrate()
        self.assertEqual(self.f.inspect(self.prior)["count"],2)

    def test_orphan_data_denied(self):
        self.migrate()
        r = self.reserve()
        with sqlite3.connect(self.f.path) as con:
            con.execute("INSERT INTO reserved_segments VALUES (?,?,?)",("f"*64,0,b"x"))
        with self.assertRaises(EvidenceRejected):
            gate.progress(**self.inputs(r))

    def test_corrupted_ciphertext_denied(self):
        self.migrate()
        r = self.reserve()
        gate.accept(**self.inputs(r),index=0,ciphertext=self.f.frames[0])
        with sqlite3.connect(self.f.path) as con:
            con.execute("UPDATE reserved_segments SET ciphertext=zeroblob(length(ciphertext))")
        with self.assertRaises(EvidenceRejected):
            gate.progress(**self.inputs(r))

    def test_read_only(self):
        self.migrate()
        r = self.reserve()
        before = self.f.path.read_bytes()
        gate.progress(**self.inputs(r))
        self.assertEqual(self.f.path.read_bytes(),before)
