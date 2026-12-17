"""v20.0 emergency freeze and exact successor recovery regressions."""
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_safety_v200 as safety
import test_witness_publication_archive_receipt_attestation_constitutional_runtime_v199 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class SafetyTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.RuntimeTests(methodName="test_real_guarded_roundtrip")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}

    def args(self,p=None,receipt=None,**changes):
        a = self.f.inputs(p,receipt)
        a.pop("conflict_head")
        a.pop("conflict_count")
        a.update(witnesses=self.roster)
        a.update(changes)
        return a

    def stop(self,p=None,receipt=None,**changes):
        a = dict(self.args(p,receipt),keys=self.keys,reason_digest="a"*64)
        a.update(changes)
        return safety.emergency_stop(**a)

    def verify(self,p=None,receipt=None,stop_pin=ZERO,**changes):
        return safety.inspect(**self.args(p,receipt,stop_pin=stop_pin,**changes))

    def test_stop_with_unpublished_event(self):
        p = self.f.reserve()
        s = self.stop(p)
        self.assertTrue(self.verify(p,stop_pin=s["stop_pin"])["stopped"])
        with self.assertRaises(EvidenceRejected):
            self.f.publish(p)

    def test_stop_without_publication_or_incident_store(self):
        self.f.f.source["path"].unlink()
        self.f.f.path.unlink()
        s = self.stop()
        self.assertTrue(self.verify(stop_pin=s["stop_pin"])["stopped"])

    def test_stop_blocks_mutations(self):
        self.stop()
        with self.assertRaises(EvidenceRejected):
            self.f.reserve()
        with self.assertRaises(EvidenceRejected):
            safety.runtime.recipient_event(**self.f.inputs(),keys=self.f.gkeys,
                action="REVOKE",recipient=self.f.t.key.public_key())

    def test_duplicate_stop_denied(self):
        self.stop()
        with self.assertRaises(EvidenceRejected):
            self.stop()

    def test_stop_wrong_witnesses_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.stop(witnesses=self.f.f.roster,keys=self.f.f.keys)

    def test_wrong_stop_pin_denied(self):
        self.stop()
        with self.assertRaises(EvidenceRejected):
            self.verify()
        with self.assertRaises(EvidenceRejected):
            self.verify(stop_pin="9"*64)

    def test_stop_rollback_detected_with_independent_pin(self):
        before = self.f.f.local.read_bytes()
        s = self.stop()
        self.f.f.local.write_bytes(before)
        with self.assertRaises(EvidenceRejected):
            self.verify(stop_pin=s["stop_pin"])

    def test_stop_atomic_rollback(self):
        with patch.object(safety,"_read",side_effect=EvidenceRejected("injected")):
            with self.assertRaises(EvidenceRejected):
                self.stop()
        self.assertFalse(self.verify()["stopped"])
        self.f.reserve()

    def recover_runtime(self,p,**changes):
        a = self.args()
        a["prior_runtime_head"] = a.pop("runtime_head")
        a.update(expected_event_digest=p["head"],stop_pin=ZERO)
        a.update(changes)
        return safety.recover_runtime(**a)

    def test_runtime_successor_recovery(self):
        p = self.f.reserve()
        before = self.f.f.local.read_bytes()
        self.assertEqual(self.recover_runtime(p)["runtime_head"],p["runtime_head"])
        self.assertEqual(self.f.f.local.read_bytes(),before)

    def test_runtime_wrong_expectation_denied(self):
        p = self.f.reserve()
        with self.assertRaises(EvidenceRejected):
            self.recover_runtime(p,expected_event_digest="9"*64)
        with self.assertRaises(EvidenceRejected):
            self.recover_runtime(p,prior_runtime_head="9"*64)

    def test_runtime_multiple_successors_denied(self):
        p = self.f.reserve()
        r = self.f.publish(p)
        self.f.accept(p,r,0)
        with self.assertRaises(EvidenceRejected):
            self.recover_runtime(p)

    def test_publication_successor_recovery(self):
        p = self.f.reserve()
        r = self.f.publish(p)
        a = self.args(p,stop_pin=ZERO,expected_event_digest=p["head"])
        self.assertEqual(safety.recover_publication(**a)["receipt_head"],r["receipt_head"])
        with self.assertRaises(EvidenceRejected):
            safety.recover_publication(**dict(a,expected_event_digest="9"*64))

    def test_historical_receipt_after_revocation_and_stop(self):
        p = self.f.reserve()
        r = self.f.publish(p)
        for i in reversed(range(len(self.f.t.t["frames"]))):
            p = self.f.accept(p,r,i)
            r = self.f.publish(p,r)
        done = safety.runtime.finalize(**self.f.inputs(p,r),keys=self.f.gkeys,**self.f.session,
                                       recipient_keys=self.f.t.f.receive_keys,receipt_nonce="c"*64)
        r = self.f.publish(done,r)
        revoked = safety.runtime.recipient_event(**self.f.inputs(done,r),keys=self.f.gkeys,
                          action="REVOKE",recipient=self.f.t.key.public_key())
        s = self.stop(revoked,r)
        result = safety.inspect_receipt(**self.args(revoked,r,stop_pin=s["stop_pin"]),
                    **self.f.session,receipt_pin=done["receipt_digest"],receipt_nonce="c"*64)
        self.assertTrue(result["stopped"])
        self.assertFalse(result["currently_active"])
        self.assertEqual(result["authorization"],"DENY")

    def test_stop_read_only_inspection(self):
        s = self.stop()
        before = self.f.f.local.read_bytes()
        self.verify(stop_pin=s["stop_pin"])
        self.assertEqual(self.f.f.local.read_bytes(),before)
