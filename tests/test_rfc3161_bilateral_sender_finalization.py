"""v8.1 actual managed receiver reconciliation and atomic sender closure."""
import copy
import hashlib
import importlib.util
import json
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

mod=load("bilateral_v81","tools/rfc3161_bilateral_sender_finalization.py")
fixture=load("managed_fixture_v80","tests/test_rfc3161_managed_distribution_admission.py")


class BilateralTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ManagedTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        a=self.f.args()
        self.sender=self.f.f.f.f
        self.path=self.sender.path
        self.config,self.roster,self.roster_pin=a["config"],a["roster"],a["roster_pin"]
        self.endpoints,self.policy_pin=a["endpoints"],a["policy_pin"]
        self.authority,self.authority_pin=a["authority"],a["authority_pin"]
        with patch.object(mod.distribution,"_send",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mod.distribution.distribute_quarantine_package(**self.sender.args())
        with sqlite3.connect(self.path) as conn:
            seq,prev,raw,self.head=conn.execute("SELECT seq,previous,raw,digest FROM quarantine_distribution").fetchone()
        self.count=seq
        request=json.loads(raw)
        self.anchors,self.proofs={},{}
        for sid in sorted(self.endpoints):
            event={"kind":"reserve","sender_previous":prev,"sender_count":seq,
                   "sender_reservation_sha256":self.head,"reservation":request,"recipient":sid}
            claim=mod.auth._claim(event,self.policy_pin,self.authority_pin)
            signatures={k:v.sign(mod.auth.AUTH_DOMAIN+mod.registry._canonical(claim)).hex()
                        for k,v in self.f.f.private.items()}
            key=self.sender.f.private[sid]
            path=self.path+"."+sid+".managed"
            receiver_args=dict(path=path,head=mod.managed.GENESIS,count=0,parent=a["parent"],
                config=self.config,roster=self.roster,roster_pin=self.roster_pin,endpoints=self.endpoints,
                policy_pin=self.policy_pin,sid=sid,signing_key=key,authority=self.authority,authority_pin=self.authority_pin)
            out=mod.managed.receive_managed_quarantine(**receiver_args,event=event,signatures=signatures)
            self.assertTrue(out["managed_admission_recorded"],out["reason"])
            receiver_args.update(head=out["receiver_head_sha256"],count=out["receiver_event_count"])
            nonce=hashlib.sha256(("bilateral-"+sid).encode()).hexdigest()
            out=mod.managed.reconcile_managed_receipt(**receiver_args,sender_reservation_pin=self.head,nonce=nonce)
            self.assertTrue(out["durable_reconciliation_recorded"],out["reason"])
            self.anchors[sid]={"previous_head":receiver_args["head"],"previous_count":receiver_args["count"],
                               "head":out["receiver_head_sha256"],"count":out["receiver_event_count"]}
            response={k:out[k] for k in ("receipt_bytes","enforcement_attestation","completion",
                                         "reconciliation_claim","reconciliation_signature")}
            response["receipt_bytes"]=response["receipt_bytes"].hex()
            self.proofs[sid]={"authority_signatures":signatures,"response":response,"nonce":nonce}

    def args(self):
        return dict(path=self.path,head=self.head,count=self.count,config=self.config,roster=self.roster,
                    roster_pin=self.roster_pin,endpoints=self.endpoints,policy_pin=self.policy_pin,
                    authority=self.authority,authority_pin=self.authority_pin,receiver_anchors=self.anchors,
                    proofs=self.proofs)

    def finalize(self,**changes):
        return mod.finalize_bilateral_sender(**dict(self.args(),**changes))

    def start(self):
        out=self.finalize()
        self.assertTrue(out["bilateral_finalization_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["distributed_enforcement_proven"])
        return out

    def audit(self,out,**changes):
        a=self.args()
        a.pop("proofs")
        a.update(head=out["sender_head_sha256"],count=out["sender_event_count"],
                 expected_finalization_pin=out["finalization_sha256"])
        return mod.audit_bilateral_sender(**dict(a,**changes))

    def test_pending_completion_and_bilateral_audit(self):
        out=self.start()
        self.assertEqual(out["sender_event_count"],2)
        self.assertTrue(self.audit(out)["bilateral_finalization_valid"])
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(json.loads(conn.execute("SELECT raw FROM quarantine_distribution WHERE seq=2").fetchone()[0])["kind"],"complete")

    def test_failed_history_preserved(self):
        sid=sorted(self.proofs)[0]
        sig=self.proofs[sid]["response"]["completion"]["receipt_signature"]
        out=mod.distribution._finish(self.path,self.head,self.count,self.config,self.roster,
            self.roster_pin,self.endpoints,self.policy_pin,"failed",{sid:sig})
        self.assertTrue(out["distribution_journal_valid"],out["reason"])
        self.head,self.count=out["journal_head_sha256"],out["journal_event_count"]
        out=self.start()
        self.assertEqual(out["original_sender_status"],"failed")
        self.assertEqual(out["sender_head_sha256"],self.head)
        self.assertTrue(self.audit(out)["bilateral_finalization_valid"])

    def test_missing_recipient_and_stale_anchor_denied(self):
        bad=copy.deepcopy(self.proofs)
        bad.pop(next(iter(bad)))
        self.assertFalse(self.finalize(proofs=bad)["bilateral_finalization_recorded"])
        self.assertFalse(self.finalize(head="f"*64)["bilateral_finalization_recorded"])

    def test_post_reconciliation_pin_and_signature_denied(self):
        anchors=copy.deepcopy(self.anchors)
        anchors[next(iter(anchors))]["head"]="f"*64
        self.assertFalse(self.finalize(receiver_anchors=anchors)["bilateral_finalization_recorded"])
        bad=copy.deepcopy(self.proofs)
        bad[next(iter(bad))]["response"]["reconciliation_signature"]="0"*128
        self.assertFalse(self.finalize(proofs=bad)["bilateral_finalization_recorded"])

    def test_authority_signature_and_nonce_replay_denied(self):
        bad=copy.deepcopy(self.proofs)
        sid=next(iter(bad))
        bad[sid]["authority_signatures"][next(iter(self.authority["keys"]))]="0"*128
        self.assertFalse(self.finalize(proofs=bad)["bilateral_finalization_recorded"])
        bad=copy.deepcopy(self.proofs)
        with sqlite3.connect(self.path) as conn:
            bad[sid]["nonce"]=json.loads(conn.execute("SELECT raw FROM quarantine_distribution").fetchone()[0])["nonce"]
        self.assertFalse(self.finalize(proofs=bad)["bilateral_finalization_recorded"])

    def test_legacy_sender_fenced_and_repeated_closure_denied(self):
        out=self.start()
        with sqlite3.connect(self.path) as conn:
            for sql in ("INSERT INTO quarantine_distribution VALUES (3,'x',x'00','y')",
                        "UPDATE bilateral_finalization SET raw=x'00'","DELETE FROM bilateral_finalization"):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(sql)
        self.assertFalse(self.finalize(head=out["sender_head_sha256"],count=2)["bilateral_finalization_recorded"])
        self.assertTrue(self.audit(out)["sender_writer_fenced"])

    def test_install_failure_rolls_back_completion(self):
        with patch.object(mod,"_read",side_effect=ValueError("synthetic install failure")):
            self.assertFalse(self.finalize()["bilateral_finalization_recorded"])
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM quarantine_distribution").fetchone()[0],1)
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='bilateral_finalization'").fetchone())
        self.start()

    def test_audit_wrong_pin_and_removed_fence(self):
        out=self.start()
        self.assertFalse(self.audit(out,expected_finalization_pin="f"*64)["bilateral_finalization_valid"])
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER bilateral_sender_insert")
        self.assertFalse(self.audit(out)["bilateral_finalization_valid"])


if __name__=="__main__":
    unittest.main()
