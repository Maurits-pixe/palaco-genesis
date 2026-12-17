"""v19.9 real migrated runtime and legacy freeze regressions."""
import sqlite3
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
import witness_publication_archive_receipt_attestation_constitutional_runtime_v199 as runtime
import test_witness_publication_archive_receipt_attestation_constitutional_admission_gate_v198 as fixtures
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.GateTests(methodName="test_real_guarded_reservation")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.common = dict(path=f.path,source=f.source,auditors=f.roster,
                           conflict_head=ZERO,conflict_count=0)
        self.gkeys = f.f.f.keys
        self.pkeys = f.f.keys
        self.t = f.f.f.f
        self.session = dict(header=self.t.t["header"],header_pin=self.t.t["header_pin"],
                            args=self.t.args,recipient_key=self.t.key)
        self.m = runtime.migrate(**self.common,keys=self.gkeys)

    def inputs(self,p=None,receipt=None,**changes):
        p = self.m if p is None else p
        s = dict(self.f.source,head=p["head"],count=p["count"])
        if receipt is not None:
            s.update(receipt_head=receipt["receipt_head"],receipt_count=receipt["receipt_count"])
        a = dict(self.common,source=s,migration_pin=self.m["migration_pin"],runtime_head=p["runtime_head"])
        a.update(changes)
        return a

    def reserve(self,**changes):
        return runtime.reserve(**self.inputs(**changes),keys=self.gkeys,**self.session)

    def publish(self,p,receipt=None):
        return runtime.publish(**self.inputs(p,receipt),keys=self.pkeys)

    def accept(self,p,receipt,i):
        return runtime.accept(**self.inputs(p,receipt),keys=self.gkeys,**self.session,
                              index=i,ciphertext=self.t.t["frames"][i])

    def test_real_guarded_roundtrip(self):
        p = self.reserve()
        r = self.publish(p)
        for i in reversed(range(len(self.t.t["frames"]))):
            p = self.accept(p,r,i)
            r = self.publish(p,r)
        done = runtime.finalize(**self.inputs(p,r),keys=self.gkeys,**self.session,
                                recipient_keys=self.t.f.receive_keys,receipt_nonce="c"*64)
        r = self.publish(done,r)
        result = runtime.inspect(**self.inputs(done,r))
        self.assertEqual(result["completed_sessions"],1)
        self.assertEqual(result["status"],"VERIFIED_MATCHING_ADMISSION_PUBLICATION")
        self.assertEqual(result["authorization"],"DENY")

    def test_legacy_reserve_frozen(self):
        with self.assertRaises(EvidenceRejected):
            self.f.reserve()
        with self.assertRaises(EvidenceRejected):
            self.f.f.f.reserve(self.f.admitted)

    def test_legacy_publication_frozen(self):
        with self.assertRaises(EvidenceRejected):
            self.f.f.publish(self.f.admitted,self.f.receipt)

    def test_pending_publication_denies_mutation(self):
        p = self.reserve()
        with self.assertRaisesRegex(EvidenceRejected,"complete matching"):
            self.accept(p,self.f.receipt,0)

    def test_wrong_migration_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve(migration_pin=ZERO)

    def test_missing_runtime_proof_denied(self):
        p = self.reserve()
        with sqlite3.connect(self.f.local) as con:
            con.execute("DELETE FROM runtime_proofs")
        with self.assertRaises(EvidenceRejected):
            runtime.inspect(**self.inputs(p))

    def test_wrong_runtime_head_denied(self):
        p = self.reserve()
        with self.assertRaises(EvidenceRejected):
            runtime.inspect(**self.inputs(p,runtime_head=self.m["runtime_head"]))

    def test_replaced_prior_receipt_denied(self):
        p = self.reserve()
        with sqlite3.connect(self.f.local) as con:
            con.execute("UPDATE runtime_proofs SET prior_receipt=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            runtime.inspect(**self.inputs(p))

    def test_revocation_is_anchored(self):
        p = runtime.recipient_event(**self.inputs(),keys=self.gkeys,action="REVOKE",
                                    recipient=self.t.key.public_key())
        r = self.publish(p)
        self.assertEqual(runtime.inspect(**self.inputs(p,r))["revoked_recipients"],1)
        with self.assertRaises(EvidenceRejected):
            runtime.reserve(**self.inputs(p,r),keys=self.gkeys,**self.session)

    def test_conflict_after_migration_blocks(self):
        before = self.f.local.read_bytes()
        p = self.reserve()
        r = self.publish(p)
        after = self.f.local.read_bytes()
        self.f.local.write_bytes(before)
        a = self.inputs(self.m,r)
        incident = runtime.archive_conflict(path=self.f.path,source=a["source"],auditors=self.f.roster,
                     keys=self.f.keys,prior_head=ZERO,prior_count=0,nonce="a"*64,
                     migration_pin=self.m["migration_pin"],runtime_head=self.m["runtime_head"])
        self.f.local.write_bytes(after)
        with self.assertRaisesRegex(EvidenceRejected,"recorded admission conflict"):
            runtime.inspect(**self.inputs(p,r,conflict_head=incident["head"],conflict_count=incident["count"]))

    def test_atomic_rollback(self):
        real = runtime._replay
        def fail(*args):
            if args[3]==self.m["count"]+1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(runtime,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.reserve()
        self.assertEqual(runtime.inspect(**self.inputs())["reserved_sessions"],0)

    def test_concurrent_reservations_one_wins(self):
        def run():
            try:
                self.reserve()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_read_only(self):
        p = self.reserve()
        before = self.f.local.read_bytes()
        runtime.inspect(**self.inputs(p))
        self.assertEqual(self.f.local.read_bytes(),before)
