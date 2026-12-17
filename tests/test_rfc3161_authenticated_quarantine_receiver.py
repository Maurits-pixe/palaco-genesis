"""v7.8 durable receiver with real local reconstruction and signed receipts."""
import copy
import hashlib
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("receiver_v78","tools/rfc3161_authenticated_quarantine_receiver.py")
fixture=load("distribution_fixture_v77","tests/test_rfc3161_authenticated_quarantine_distribution.py")


def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DistributionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.path+".receiver"
        self.sid="replica-qa"

    def args(self,head=mod.GENESIS,count=0,label="first"):
        a=self.f.args(nonce=digest("replica-"+label))
        request={"kind":"reserve","package":a["raw"].hex(),"nonce":a["nonce"],
                 "signatures":a["signatures"],"nonces":{sid:digest(sid+"-"+label) for sid in a["endpoints"]},
                 "policy_pin":a["policy_pin"]}
        previous=mod.distribution.GENESIS
        pin=mod.distribution._hash(previous,1,mod.registry._canonical(request))
        return dict(path=self.path,head=head,count=count,parent=self.f.f.parent,config=a["config"],
                    roster=a["roster"],roster_pin=a["roster_pin"],endpoints=a["endpoints"],
                    policy_pin=a["policy_pin"],sid=self.sid,signing_key=self.f.f.private[self.sid],
                    raw=a["raw"],request_nonce=request["nonces"][self.sid],reservation=request,
                    sender_previous=previous,sender_count=1,expected_sender_reservation_pin=pin)

    def receive(self,**changes):
        return mod.receive_quarantine_package(**dict(self.args(),**changes))

    def audit_args(self,head,count):
        a=self.args(head,count)
        for k in ("signing_key","raw","request_nonce","reservation","sender_previous",
                  "sender_count","expected_sender_reservation_pin"):
            a.pop(k)
        return a

    def audit(self,head,count):
        return mod.audit_quarantine_receiver(**self.audit_args(head,count))

    def start(self):
        out=self.receive()
        self.assertTrue(out["receiver_receipt_issued"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["distributed_enforcement_proven"])
        return out

    def test_receipt_compatible_with_sender_and_durable_audit(self):
        out=self.start()
        a=self.args()
        mod.distribution._response(self.sid,a["reservation"],a["config"],a["policy_pin"],
                                   a["roster"],out["receipt_bytes"])
        self.assertTrue(self.audit(out["receiver_head_sha256"],2)["local_enforcement_attestation_valid"])
        self.assertEqual(out["enforcement_attestation"]["verified_write_fence_count"],12)

    def test_real_sender_adapter_two_recipients(self):
        f=self.f
        heads={}
        def send(endpoint,nonce,raw):
            sid=next(k for k,v in f.endpoints.items() if v==endpoint)
            with sqlite3.connect(f.path) as conn:
                seq,prev,body,pin=conn.execute("SELECT seq,previous,raw,digest FROM quarantine_distribution").fetchone()
            a=self.args()
            a.update(path=self.path+"."+sid,sid=sid,signing_key=f.f.private[sid],
                     raw=raw,request_nonce=nonce,reservation=mod.json.loads(body),
                     sender_previous=prev,sender_count=seq,expected_sender_reservation_pin=pin)
            out=mod.receive_quarantine_package(**a)
            self.assertTrue(out["receiver_receipt_issued"],out["reason"])
            heads[sid]=out["receiver_head_sha256"]
            return out["receipt_bytes"]
        with patch.object(fixture.mod,"_send",side_effect=send):
            out=fixture.mod.distribute_quarantine_package(**f.args())
        self.assertTrue(out["authenticated_distribution_receipts_recorded"],out["reason"])
        self.assertEqual(len(heads),2)

    def test_wrong_sender_pin_request_and_key_denied(self):
        for changes in ({"expected_sender_reservation_pin":"f"*64},{"request_nonce":"f"*64},
                        {"raw":self.f.f.raw+b" "},{"signing_key":Ed25519PrivateKey.generate()}):
            self.assertFalse(self.receive(**changes)["receiver_receipt_issued"])

    def test_replay_and_new_challenge(self):
        out=self.start()
        head=out["receiver_head_sha256"]
        self.assertFalse(self.receive(head=head,count=2)["receiver_receipt_issued"])
        self.assertFalse(self.receive()["receiver_receipt_issued"])
        out=mod.receive_quarantine_package(**self.args(head,2,"second"))
        self.assertTrue(out["receiver_receipt_issued"],out["reason"])
        self.assertEqual(self.audit(out["receiver_head_sha256"],4)["consumed_challenge_count"],6)

    def test_failed_reconstruction_retains_pending_and_abandon(self):
        with patch.object(mod.replica,"reconstruct_quarantined_pair",return_value={
                "quarantine_pair_reconstructed":False}):
            out=self.receive()
        self.assertFalse(out["receiver_receipt_issued"])
        head=out["reservation_sha256"]
        self.assertEqual(self.audit(head,1)["pending_reservation_sha256"],head)
        out=mod.abandon_receiver_reservation(**self.audit_args(head,1))
        self.assertTrue(out["receiver_journal_valid"],out["reason"])
        self.assertFalse(self.receive(head=out["receiver_head_sha256"],count=2)["receiver_receipt_issued"])

    def test_missing_fence_invalidates_historical_audit(self):
        out=self.start()
        with sqlite3.connect(out["recovery_paths"][1]) as conn:
            conn.execute("DROP TRIGGER quarantine_handoff_insert")
        self.assertFalse(self.audit(out["receiver_head_sha256"],2)["receiver_journal_valid"])

    def test_completion_failure_never_returns_receipt(self):
        original=mod._append
        def fail(conn,head,count,event):
            if event["kind"]=="complete":
                raise sqlite3.OperationalError("synthetic commit failure")
            return original(conn,head,count,event)
        with patch.object(mod,"_append",side_effect=fail):
            out=self.receive()
        self.assertFalse(out["receiver_receipt_issued"])
        self.assertNotIn("receipt_bytes",out)
        self.assertEqual(self.audit(out["reservation_sha256"],1)["pending_reservation_sha256"],
                         out["reservation_sha256"])

    def test_receiver_journal_tamper(self):
        out=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM quarantine_receiver")
            conn.execute("DROP TRIGGER quarantine_receiver_no_update")
            conn.execute("UPDATE quarantine_receiver SET raw=x'00' WHERE seq=2")
        self.assertFalse(self.audit(out["receiver_head_sha256"],2)["receiver_journal_valid"])


if __name__=="__main__":
    unittest.main()
