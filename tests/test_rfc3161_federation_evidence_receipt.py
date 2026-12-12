"""v9.5 offline addressed receipts using signed v9.4 fixtures."""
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

mod=load("receipt_v95","tools/rfc3161_federation_evidence_receipt.py")
fixture=load("continuity_fixture_v94","tests/test_rfc3161_authority_federation_continuity.py")
digest,roster=fixture.digest,fixture.roster


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ContinuityTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.advance(self.f.checkpoint("first",("a","b")))
        self.f.advance(self.f.checkpoint("second"))
        self.path=self.f.path+".receipt"
        self.sp,self.senders=roster("distributor")
        self.rp,self.receivers=roster("recipient")
        self.sender_pin=mod.remote._digest(mod.SENDER_DOMAIN,self.senders)
        self.receiver_pin=mod.remote._digest(mod.RECEIVER_DOMAIN,self.receivers)
        self.recipient={"mundo":4444,"citadel":5}
        self.nonce=digest("receipt-fresh")
        self.patches=[patch.object(mod.continuity.federation,"_separate"),
                      patch.object(mod.continuity.federation,"_capture",
                                   side_effect=lambda v:copy.deepcopy(self.f.views[v["path"]]))]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def inputs(self):
        a=self.f.inputs()
        a.update(path=self.path,recipient=self.recipient,senders=self.senders,sender_pin=self.sender_pin,
                 receivers=self.receivers,receiver_pin=self.receiver_pin,nonce=self.nonce)
        return a

    def package(self):
        a=self.inputs()
        a.update(path=self.f.path,nonce=digest("distribution-fresh"))
        out=mod.prepare_distribution(**a)
        self.assertTrue(out["distribution_claim_prepared"],out["reason"])
        raw=mod.registry._canonical(out["claim"])
        package={"snapshot":out["snapshot"],"claim":out["claim"],
                 "signatures":{k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in self.sp.items()}}
        pin=hashlib.sha256(mod.PACKAGE_DOMAIN+mod.registry._canonical(package)).hexdigest()
        return dict(self.inputs(),package=package,expected_package_pin=pin)

    def args(self):
        a=self.package()
        p=mod.prepare_receipt(**a)
        self.assertTrue(p["receipt_claim_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.RECEIPT_DOMAIN+mod.registry._canonical(p["claim"])).hex()
                         for k,v in self.rp.items()}
        return a

    def start(self,a=None):
        a=self.args() if a is None else a
        out=mod.record_receipt(**a)
        self.assertTrue(out["federation_receipt_recorded"],out["reason"])
        self.assertFalse(out["external_delivery_proven"])
        self.assertFalse(out["authorization_granted"])
        audit={k:v for k,v in a.items() if k not in ("package","signatures")}
        return out["receipt_sha256"],audit

    def test_receipt_without_original_continuity_database(self):
        a=self.args()
        Path(self.f.path).unlink()
        pin,b=self.start(a)
        self.assertTrue(mod.audit_receipt(**dict(b,expected_receipt_pin=pin))["federation_receipt_valid"])

    def test_wrong_recipient_and_bounds_denied(self):
        a=self.package()
        for address in ({"mundo":1,"citadel":1},{"mundo":4445,"citadel":1},{"mundo":True,"citadel":1}):
            self.assertFalse(mod.prepare_receipt(**dict(a,recipient=address))["receipt_claim_prepared"])

    def test_bad_package_pin_and_snapshot_tampering(self):
        a=self.package()
        self.assertFalse(mod.prepare_receipt(**dict(a,expected_package_pin="f"*64))["receipt_claim_prepared"])
        a["package"]["snapshot"]["events"].pop()
        a["expected_package_pin"]=hashlib.sha256(mod.PACKAGE_DOMAIN+mod.registry._canonical(a["package"])).hexdigest()
        self.assertFalse(mod.prepare_receipt(**a)["receipt_claim_prepared"])

    def test_signature_sets_required(self):
        a=self.args()
        self.assertFalse(mod.record_receipt(**dict(a,signatures={}))["federation_receipt_recorded"])
        a["package"]["signatures"]={}
        a["expected_package_pin"]=hashlib.sha256(mod.PACKAGE_DOMAIN+mod.registry._canonical(a["package"])).hexdigest()
        self.assertFalse(mod.prepare_receipt(**{k:v for k,v in a.items() if k!="signatures"})["receipt_claim_prepared"])

    def test_cross_role_replay_and_overlap(self):
        a=self.package()
        for nonce in (digest("distribution-fresh"),digest("continuity-0"),digest("checkpoint-first")):
            self.assertFalse(mod.prepare_receipt(**dict(a,nonce=nonce))["receipt_claim_prepared"])
        a.update(receivers=self.senders,receiver_pin=mod.remote._digest(mod.RECEIVER_DOMAIN,self.senders))
        self.assertFalse(mod.prepare_receipt(**a)["receipt_claim_prepared"])

    def test_source_required_and_alias_denied(self):
        a=self.package()
        first=next(iter(self.f.sources.values()))["path"]
        self.assertFalse(mod.prepare_receipt(**dict(a,path=first))["receipt_claim_prepared"])
        Path(first).unlink()
        self.assertFalse(mod.prepare_receipt(**a)["receipt_claim_prepared"])

    def test_no_overwrite_and_fence_tampering(self):
        a=self.args()
        pin,b=self.start(a)
        self.assertFalse(mod.record_receipt(**a)["federation_receipt_recorded"])
        self.assertFalse(mod.audit_receipt(**dict(b,expected_receipt_pin="f"*64))["federation_receipt_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM federation_receipt")
            conn.execute("DROP TRIGGER federation_receipt_no_update")
        self.assertFalse(mod.audit_receipt(**dict(b,expected_receipt_pin=pin))["federation_receipt_valid"])

    def test_consistent_source_cannot_issue_conflict_package(self):
        self.f.path=str(self.f.root/"consistent")
        self.f.head,self.f.count=mod.continuity.GENESIS,0
        self.f.advance(self.f.checkpoint("clean"))
        a=self.inputs()
        a.update(path=self.f.path,nonce=digest("distribution-clean"))
        self.assertFalse(mod.prepare_distribution(**a)["distribution_claim_prepared"])


if __name__=="__main__":
    unittest.main()
