"""v7.4 actual signed handoff histories and independent conflict review."""
import copy
import hashlib
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("cross_handoff_v74","tools/rfc3161_cross_register_handoff_conflicts.py")
fixture=load("handoff_fixture_v73","tests/test_rfc3161_recovery_publication_witness_succession.py")
def nonce(label):
    return hashlib.sha256(label.encode()).hexdigest()


class CrossRegisterTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.HandoffTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        new,head=self.f.start()
        self.left=dict(path=self.f.path,head=head,count=1,roster_pin=mod.handoff._pin(new))
        self.new=new
        self.path=self.f.path+".conflict"
        self.f.path+=".rival"
        rival=self.f.successor(self.f.old,"publication-w","publication-y")
        out=self.f.record(self.f.event(self.f.old,rival,n=nonce("rival-handoff"),
                                       an=nonce("rival-anchor")))
        self.assertTrue(out["publication_witness_handoff_recorded"],out["reason"])
        self.right=dict(path=self.f.path,head=out["handoff_head_sha256"],count=1,
                        roster_pin=mod.handoff._pin(rival))
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("conflict-a","conflict-b")}
        self.reviewers={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                        "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.reviewers)

    def prepare(self,left=None,right=None):
        return mod.prepare_handoff_conflict(self.left if left is None else left,
            self.right if right is None else right,self.f.a,self.f.ar,self.f.pin)

    def args(self,n=None):
        n=nonce("conflict-review") if n is None else n
        out=self.prepare()
        self.assertTrue(out["handoff_split_view_detected"],out["reason"])
        origin=mod.handoff._origin(self.f.a)
        claim=mod._claim(origin,out["conflict_views"],out["divergence_handoff_index"],
                         self.f.pin,self.pin,n)
        sigs={sid:k.sign(mod.REVIEW_DOMAIN+mod.registry._canonical(claim)).hex()
              for sid,k in self.private.items()}
        return dict(path=self.path,left=self.left,right=self.right,publication_inputs=self.f.a,
            anchor_roster=self.f.ar,anchor_pin=self.f.pin,reviewers=self.reviewers,
            review_pin=self.pin,nonce=n,signatures=sigs)

    def record(self,**changes):
        return mod.record_handoff_conflict(**dict(self.args(),**changes))

    def audit(self,pin):
        return mod.audit_handoff_conflict(self.path,pin,self.f.a,self.f.ar,self.f.pin,
                                         self.reviewers,self.pin)

    def start(self):
        out=self.record()
        self.assertTrue(out["handoff_conflict_recorded"],out["reason"])
        self.assertTrue(out["handoff_quarantine_active"])
        self.assertFalse(out["authorization_granted"])
        return out["conflict_sha256"]

    def test_conflict_recorded_and_replay_without_view_files(self):
        pin=self.start()
        Path(self.left["path"]).unlink()
        Path(self.right["path"]).unlink()
        out=self.audit(pin)
        self.assertTrue(out["handoff_conflict_ledger_valid"],out["reason"])
        self.assertEqual(out["divergence_handoff_index"],1)
        self.assertTrue(out["handoff_quarantine_active"])

    def test_same_history_and_strict_prefix_not_conflict(self):
        copy_path=self.f.path+".copy"
        import shutil
        shutil.copyfile(self.left["path"],copy_path)
        same=dict(self.left,path=copy_path)
        out=self.prepare(right=same)
        self.assertTrue(out["cross_register_comparison_valid"],out["reason"])
        self.assertFalse(out["handoff_split_view_detected"])
        self.f.path=copy_path
        final=self.f.successor(self.new,"publication-q","publication-y")
        out=self.f.record(self.f.event(self.new,final,self.left["head"],1),self.new,self.left["head"],1)
        self.assertTrue(out["publication_witness_handoff_recorded"],out["reason"])
        extended=dict(path=copy_path,head=out["handoff_head_sha256"],count=2,
                      roster_pin=mod.handoff._pin(final))
        out=self.prepare(right=extended)
        self.assertTrue(out["cross_register_comparison_valid"],out["reason"])
        self.assertFalse(out["handoff_split_view_detected"])

    def test_forged_view_and_stale_anchor_denied(self):
        for change in ({"head":"f"*64},{"roster_pin":"f"*64},{"count":2}):
            self.assertFalse(self.prepare(right=dict(self.right,**change))["cross_register_comparison_valid"])

    def test_independent_review_quorum_and_binding(self):
        for change in ({"signatures":{"conflict-a":"0"*128,"conflict-b":"0"*128}},
                       {"review_pin":"f"*64},{"nonce":nonce("different-review")}):
            self.assertFalse(self.record(**change)["handoff_conflict_recorded"])

    def test_reviewer_overlap_and_consumed_nonce_denied(self):
        self.assertFalse(mod.record_handoff_conflict(**self.args(fixture.nonce("handoff-0")))[
            "handoff_conflict_recorded"])
        self.reviewers["organizations"]["conflict-a"]=self.f.old["members"]["publication-x"]["organization"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.reviewers)
        self.assertFalse(self.record()["handoff_conflict_recorded"])

    def test_single_conflict_and_alias_protection(self):
        self.assertFalse(self.record(path=self.left["path"])["handoff_conflict_recorded"])
        self.assertFalse(self.prepare(right=self.left)["cross_register_comparison_valid"])
        pin=self.start()
        self.assertFalse(self.record()["handoff_conflict_recorded"])
        self.assertTrue(self.audit(pin)["handoff_conflict_ledger_valid"])

    def test_reverse_view_order_same_signed_claim(self):
        args=self.args()
        args["left"],args["right"]=args["right"],args["left"]
        self.assertTrue(mod.record_handoff_conflict(**args)["handoff_conflict_recorded"])

    def test_tamper_and_wrong_external_pin_denied(self):
        pin=self.start()
        self.assertFalse(self.audit("f"*64)["handoff_conflict_ledger_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM handoff_conflict")
            conn.execute("DROP TRIGGER handoff_conflict_no_update")
            conn.execute("UPDATE handoff_conflict SET raw=x'00'")
        self.assertFalse(self.audit(pin)["handoff_conflict_ledger_valid"])


if __name__=="__main__":
    unittest.main()
