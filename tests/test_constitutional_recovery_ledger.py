"""v10.8 repeated recovery events over real signed dual-copy vault fixtures."""
import copy
import importlib.util
import sqlite3
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("ledger_v108","tools/constitutional_recovery_ledger.py")
fixture=load("succession_fixture_v106","tests/test_constitutional_custodian_succession.py")


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.rotation()
        self.prior=copy.deepcopy(self.f.args())
        self.ep,self.recovery=fixture.roster("emergency")
        self.rp,self.reviewers=self.f.rp,self.f.reviewers
        self.cp,self.current=self.f.np,self.f.new
        self.recovery_pin=mod.succession._pin(self.recovery)
        self.policy_pin=mod.handoff.policy_digest(self.prior["initial_pin"],self.recovery_pin)
        self.path=str(self.f.f.root/"recovery.sqlite")
        self.views=[]
        self.count=0
        p=mod.prepare_origin(self.prior,self.recovery,self.recovery_pin,self.policy_pin)
        self.assertIn("origin_sha256",p,p["reason"])
        self.head=p["origin_sha256"]

    def inputs(self):
        return dict(path=self.path,head=self.head,count=self.count,prior=self.prior,recovery=self.recovery,
                    recovery_pin=self.recovery_pin,policy_pin=self.policy_pin,views=self.views)

    def request(self,mode="EMERGENCY_CUSTODY"):
        private,new=fixture.roster("successor-"+str(self.count))
        if mode=="EMERGENCY_CUSTODY":
            self.f.add_vault(private,new)
            groups={"recovery":self.ep,"current_reviewers":self.rp,"new_custodians":private}
        else:
            self.f.add_vault(self.cp,self.current)
            groups={"current_custodians":self.cp,"old_reviewers":self.rp,"new_reviewers":private}
        a=dict(self.inputs(),mode=mode,new_roster=new,next_view=self.f.views[-1],
               nonce=__import__("hashlib").sha256(("ledger-"+str(self.count)).encode()).hexdigest(),incident="f"*64)
        return a,groups,private,new

    def signed(self,mode="EMERGENCY_CUSTODY"):
        a,groups,private,new=self.request(mode)
        p=mod.prepare_recovery(**a)
        self.assertTrue(p["recovery_prepared"],p["reason"])
        a["signatures"]={k:fixture.sign(v,mod.CLAIM_DOMAIN,p["claim"]) for k,v in groups.items()}
        return a,private,new

    def advance(self,mode="EMERGENCY_CUSTODY"):
        a,private,new=self.signed(mode)
        out=mod.record_recovery(**a)
        self.assertTrue(out["recovery_recorded"],out["reason"])
        self.head,self.count=out["ledger_head_sha256"],out["event_count"]
        self.views.append(a["next_view"])
        if mode=="EMERGENCY_CUSTODY":
            self.cp,self.current=private,new
        else:
            self.rp,self.reviewers=private,new
        return out

    def test_multiple_cycles_and_cumulative_retirement(self):
        self.advance()
        old_review=set(self.reviewers["keys"])
        self.advance("REVIEWER_SUCCESSION")
        out=self.advance()
        self.assertEqual(out["event_count"],3)
        self.assertEqual(out["generation"],5)
        self.assertEqual(set(out["retired_reviewers"]["identities"]),old_review)
        self.assertEqual(len(out["retired_custody"]["identities"]),6)
        self.assertTrue(mod.audit_recovery(**self.inputs())["recovery_history_valid"])
        self.assertFalse(out["authorization_granted"])

    def test_stale_compare_and_swap_and_duplicate_event(self):
        a,_,_=self.signed()
        self.assertTrue(mod.record_recovery(**a)["recovery_recorded"])
        self.assertFalse(mod.record_recovery(**a)["recovery_recorded"])

    def test_invalid_quorum_and_genesis_retry(self):
        a,_,_=self.signed()
        self.assertFalse(mod.record_recovery(**dict(a,signatures={}))["recovery_recorded"])
        self.assertTrue(mod.record_recovery(**a)["recovery_recorded"])

    def test_retired_reviewer_and_custodian_reuse(self):
        old=copy.deepcopy(self.reviewers)
        self.advance("REVIEWER_SUCCESSION")
        a,*_=self.request()
        for candidate in (old,self.f.f.roster,self.recovery,self.current):
            self.assertFalse(mod.prepare_recovery(**dict(a,new_roster=candidate))["recovery_prepared"])

    def test_nonce_reuse_and_missing_archive(self):
        self.advance()
        a,*_=self.request()
        self.assertFalse(mod.prepare_recovery(**dict(a,nonce="a"*64))["recovery_prepared"])
        Path(a["next_view"]["replica"]).unlink()
        self.assertFalse(mod.prepare_recovery(**a)["recovery_prepared"])

    def test_external_anchors_and_rollback(self):
        self.advance()
        for change in (dict(head="f"*64),dict(count=0,views=[]),dict(policy_pin="f"*64)):
            self.assertFalse(mod.audit_recovery(**dict(self.inputs(),**change))["recovery_history_valid"])

    def test_update_delete_fences_and_schema_tamper(self):
        self.advance()
        with sqlite3.connect(self.path) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("DELETE FROM recovery_events")
            c.execute("DROP TRIGGER recovery_no_update")
        self.assertFalse(mod.audit_recovery(**self.inputs())["recovery_history_valid"])

    def test_archive_alias_denied(self):
        a,*_=self.request()
        self.assertFalse(mod.prepare_recovery(**dict(a,path=a["next_view"]["primary"]))["recovery_prepared"])


if __name__=="__main__":
    unittest.main()
