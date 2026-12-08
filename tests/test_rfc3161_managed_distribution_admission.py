"""v8.0 managed authorization, old writer fence and durable reconciliation."""
import copy
import hashlib
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("managed_v80","tools/rfc3161_managed_distribution_admission.py")
fixture=load("authority_fixture_v79","tests/test_rfc3161_sender_authorization_receiver_reconciliation.py")


class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReconciliationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.a.update(path=self.f.a["path"]+".managed",head=mod.GENESIS,count=0)
        self.nonce=hashlib.sha256(b"managed-reconciliation").hexdigest()

    def args(self):
        return self.f.args()

    def receive(self,**changes):
        return mod.receive_managed_quarantine(**dict(self.args(),**changes))

    def audit_args(self):
        a=self.args()
        for k in ("signing_key","event","signatures"):
            a.pop(k)
        return a

    def audit(self,**changes):
        return mod.audit_managed_receiver(**dict(self.audit_args(),**changes))

    def start(self):
        out=self.receive()
        self.assertTrue(out["managed_admission_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.f.a.update(head=out["receiver_head_sha256"],count=out["receiver_event_count"])
        return out

    def reconcile(self,nonce=None,**changes):
        a=self.audit_args()
        a.update(signing_key=self.f.a["signing_key"],sender_reservation_pin=self.f.event["sender_reservation_sha256"],
                 nonce=self.nonce if nonce is None else nonce)
        return mod.reconcile_managed_receipt(**dict(a,**changes))

    def test_authority_persisted_and_audited(self):
        self.start()
        self.assertTrue(self.audit()["managed_receiver_valid"])
        with sqlite3.connect(self.f.a["path"]) as conn:
            event=mod.json.loads(conn.execute("SELECT raw FROM managed_receiver WHERE seq=1").fetchone()[0])
        self.assertEqual(event["signatures"],self.args()["signatures"])

    def test_legacy_receiver_blocked_and_managed_audit_survives(self):
        self.start()
        a=self.f.f.args()
        a["path"]=self.f.a["path"]
        out=mod.receiver.receive_quarantine_package(**a)
        self.assertFalse(out["receiver_receipt_issued"])
        self.assertTrue(self.audit()["managed_receiver_valid"])
        with sqlite3.connect(a["path"]) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM quarantine_receiver").fetchone()[0],0)

    def test_invalid_authorization_before_write(self):
        self.assertFalse(self.receive(authority_pin="f"*64)["managed_admission_recorded"])
        self.assertFalse(Path(self.f.a["path"]).exists())

    def test_reconciliation_durable_and_compatible(self):
        first=self.start()
        previous=dict(self.f.a)
        out=self.reconcile()
        self.assertTrue(out["durable_reconciliation_recorded"],out["reason"])
        self.assertEqual(out["receipt_bytes"],first["receipt_bytes"])
        a=self.args()
        for k in ("path","head","count","parent","signing_key"):
            a.pop(k)
        response={k:out[k] for k in ("receipt_bytes","enforcement_attestation","completion",
                                     "reconciliation_claim","reconciliation_signature")}
        checked=mod.auth.verify_reconciled_receipt(**a,expected_receiver_head=previous["head"],
            expected_receiver_count=previous["count"],expected_nonce=self.nonce,response=response)
        self.assertTrue(checked["receiver_reconciliation_valid"],checked["reason"])
        self.f.a.update(head=out["receiver_head_sha256"],count=out["receiver_event_count"])
        self.assertEqual(self.audit()["consumed_challenge_count"],4)
        self.assertFalse(self.reconcile()["durable_reconciliation_recorded"])

    def test_stale_anchor_and_missing_fence(self):
        first=self.start()
        self.assertFalse(self.reconcile(head=mod.GENESIS,count=0)["durable_reconciliation_recorded"])
        with sqlite3.connect(first["recovery_paths"][1]) as conn:
            conn.execute("DROP TRIGGER quarantine_handoff_insert")
        self.assertFalse(self.reconcile()["durable_reconciliation_recorded"])

    def test_pending_abandon_and_replay(self):
        with patch.object(mod.replica,"reconstruct_quarantined_pair",return_value={
                "quarantine_pair_reconstructed":False}):
            out=self.receive()
        self.assertFalse(out["receiver_receipt_issued"])
        self.f.a.update(head=out["reservation_sha256"],count=1)
        self.assertFalse(self.reconcile()["durable_reconciliation_recorded"])
        out=mod.abandon_managed_reservation(**self.audit_args())
        self.assertTrue(out["managed_receiver_valid"],out["reason"])
        self.f.a.update(head=out["receiver_head_sha256"],count=2)
        self.assertFalse(self.receive()["managed_admission_recorded"])

    def test_reconciliation_commit_failure_no_receipt(self):
        self.start()
        with patch.object(mod,"_append",side_effect=sqlite3.OperationalError("simulated failure")):
            out=self.reconcile()
        self.assertFalse(out["durable_reconciliation_recorded"])
        self.assertNotIn("receipt_bytes",out)
        self.assertTrue(self.reconcile()["durable_reconciliation_recorded"])

    def test_unmanaged_database_and_removed_legacy_fence_denied(self):
        path=self.f.a["path"]
        with sqlite3.connect(path) as conn:
            conn.execute("CREATE TABLE unrelated(x)")
        self.assertFalse(self.receive()["managed_admission_recorded"])
        Path(path).unlink()
        self.start()
        with sqlite3.connect(path) as conn:
            conn.execute("DROP TRIGGER managed_legacy_fence")
        self.assertFalse(self.audit()["managed_receiver_valid"])


if __name__=="__main__":
    unittest.main()
