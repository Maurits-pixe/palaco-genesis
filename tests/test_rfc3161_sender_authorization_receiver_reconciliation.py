"""v7.9 signed sender authority and lost receipt reconciliation."""
import copy
import hashlib
import importlib.util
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

mod=load("sender_authority_v79","tools/rfc3161_sender_authorization_receiver_reconciliation.py")
fixture=load("receiver_fixture_v78","tests/test_rfc3161_authenticated_quarantine_receiver.py")
def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReceiverTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        a=self.f.args()
        self.event=dict(kind="reserve",sender_previous=a["sender_previous"],sender_count=a["sender_count"],
            sender_reservation_sha256=a["expected_sender_reservation_pin"],reservation=a["reservation"],
            recipient=a["sid"])
        self.a={k:v for k,v in a.items() if k not in ("raw","request_nonce","reservation",
                        "sender_previous","sender_count","expected_sender_reservation_pin")}
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("sender-auth-a","sender-auth-b")}
        self.authority={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                         "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.authority)

    def args(self):
        claim=mod._claim(self.event,self.a["policy_pin"],self.pin)
        return dict(self.a,event=self.event,authority=self.authority,authority_pin=self.pin,
                    signatures={sid:k.sign(mod.AUTH_DOMAIN+mod.registry._canonical(claim)).hex()
                                for sid,k in self.private.items()})

    def receive(self,**changes):
        return mod.receive_authorized_quarantine(**dict(self.args(),**changes))

    def start(self):
        out=self.receive()
        self.assertTrue(out["receiver_receipt_issued"],out["reason"])
        self.assertTrue(out["sender_reservation_authorization_valid"])
        self.assertFalse(out["authorization_granted"])
        self.a.update(head=out["receiver_head_sha256"],count=out["receiver_event_count"])
        return out

    def reconcile(self,**changes):
        return mod.reconcile_authorized_receipt(**dict(self.args(),
                    reconciliation_nonce=digest("fresh-reconciliation"),**changes))

    def verify_args(self,out):
        a=self.args()
        for k in ("path","head","count","parent","signing_key"):
            a.pop(k)
        response={k:out[k] for k in ("receipt_bytes","enforcement_attestation","completion",
                                     "reconciliation_claim","reconciliation_signature")}
        return dict(a,expected_receiver_head=self.a["head"],expected_receiver_count=self.a["count"],
                    expected_nonce=digest("fresh-reconciliation"),response=response)

    def test_receipt_reconciliation_readonly_no_reconstruction(self):
        first=self.start()
        before=Path(self.a["path"]).read_bytes()
        with patch.object(mod.receiver.replica,"reconstruct_quarantined_pair") as build:
            out=self.reconcile()
            build.assert_not_called()
        self.assertTrue(out["original_receipt_reconciled"],out["reason"])
        self.assertEqual(out["receipt_bytes"],first["receipt_bytes"])
        self.assertEqual(Path(self.a["path"]).read_bytes(),before)
        checked=mod.verify_reconciled_receipt(**self.verify_args(out))
        self.assertTrue(checked["receiver_reconciliation_valid"],checked["reason"])
        self.assertFalse(checked["distributed_enforcement_proven"])

    def test_forged_authority_before_receiver_write(self):
        with patch.object(mod.receiver,"receive_quarantine_package") as receive:
            for changes in ({"authority_pin":"f"*64},{"signatures":{"sender-auth-a":"0"*128,
                               "sender-auth-b":"0"*128}}):
                self.assertFalse(self.receive(**changes)["sender_reservation_authorization_valid"])
            receive.assert_not_called()

    def test_authority_role_overlap_denied(self):
        self.authority["organizations"]["sender-auth-a"]=self.a["roster"]["organizations"]["replica-qa"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.authority)
        self.assertFalse(self.receive()["sender_reservation_authorization_valid"])

    def test_altered_reservation_denied(self):
        event=copy.deepcopy(self.event)
        event["sender_count"]=2
        self.assertFalse(self.receive(event=event)["sender_reservation_authorization_valid"])

    def test_stale_anchor_and_missing_fence_deny_reconciliation(self):
        first=self.start()
        self.assertFalse(self.reconcile(head=mod.receiver.GENESIS,count=0)["original_receipt_reconciled"])
        import sqlite3
        with sqlite3.connect(first["recovery_paths"][1]) as conn:
            conn.execute("DROP TRIGGER quarantine_handoff_insert")
        self.assertFalse(self.reconcile()["original_receipt_reconciled"])

    def test_pending_reservation_cannot_return_receipt(self):
        with patch.object(mod.receiver.replica,"reconstruct_quarantined_pair",
                          return_value={"quarantine_pair_reconstructed":False}):
            out=self.receive()
        self.assertFalse(out["receiver_receipt_issued"])
        self.a.update(head=out["reservation_sha256"],count=1)
        self.assertFalse(self.reconcile()["original_receipt_reconciled"])

    def test_reconciliation_response_pins_and_signatures(self):
        self.start()
        out=self.reconcile()
        self.assertTrue(out["original_receipt_reconciled"],out["reason"])
        a=self.verify_args(out)
        for changes in ({"expected_nonce":"f"*64},{"expected_receiver_head":"f"*64},
                        {"expected_receiver_count":4}):
            self.assertFalse(mod.verify_reconciled_receipt(**dict(a,**changes))[
                "receiver_reconciliation_valid"])
        for field in ("reconciliation_signature",):
            bad=copy.deepcopy(a)
            bad["response"][field]="0"*128
            self.assertFalse(mod.verify_reconciled_receipt(**bad)["receiver_reconciliation_valid"])
        bad=copy.deepcopy(a)
        bad["response"]["completion"]["attestation_signature"]="0"*128
        self.assertFalse(mod.verify_reconciled_receipt(**bad)["receiver_reconciliation_valid"])

    def test_consumed_challenge_denied(self):
        self.start()
        a=self.args()
        a["reconciliation_nonce"]=self.event["reservation"]["nonce"]
        self.assertFalse(mod.reconcile_authorized_receipt(**a)["original_receipt_reconciled"])


if __name__=="__main__":
    unittest.main()
