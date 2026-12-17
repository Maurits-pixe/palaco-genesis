"""v6.4 signed temporal succession ledger regressions."""
import copy
import importlib.util
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("temporal_v64","tools/rfc3161_durable_constitutional_succession.py")
fixture=load("succession_fixture_v63","tests/test_rfc3161_constitutional_role_succession.py")


class TemporalSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RoleSuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=str(Path(temp.name)/"succession.sqlite")
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("time-a","time-b")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex()
                             for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.now=1797000000
        self.gen=self.f.args([])

    def event(self,h,head=mod.GENESIS,count=0,kind="genesis",nonce="1"*64,
              observed=None,review=None):
        payload={"kind":kind,"history":h,"review":review}
        claim=mod._time_claim(payload,head,count,self.pin,nonce,
                              self.now if observed is None else observed)
        return {"payload":payload,"time_claim":claim,"time_signatures":{
            sid:key.sign(mod.TIME_DOMAIN+mod.registry._canonical(claim)).hex()
            for sid,key in self.private.items()}}

    def append(self,event,head=mod.GENESIS,count=0,**kw):
        args=dict(path=self.path,head=head,count=count,genesis_policy_pin=self.gen["genesis_policy_pin"],
                  genesis_trust_pin=self.gen["genesis_trust_pin"],time_roster=self.roster,
                  time_roster_pin=self.pin,event=event,externally_authenticated_now=self.now)
        return mod.record_temporal_succession_event(**dict(args,**kw))

    def audit(self,head,count):
        return mod.audit_temporal_succession_ledger(self.path,head,count,
                    self.gen["genesis_policy_pin"],self.gen["genesis_trust_pin"],self.roster,self.pin)

    def start(self):
        out=self.append(self.event(self.gen))
        self.assertTrue(out["succession_ledger_valid"],out["reason"])
        return out["ledger_head_sha256"]

    def transition(self):
        new=self.f.successor(self.f.old)
        one=self.f.entry(self.f.old,new,self.f.head)
        return self.f.args([one])

    def advance(self,head):
        h=self.transition()
        out=self.append(self.event(h,head,1,"transition","2"*64),head,1)
        self.assertTrue(out["succession_ledger_valid"],out["reason"])
        return h,out["ledger_head_sha256"]

    def test_signed_genesis_transition_audit(self):
        _,head=self.advance(self.start())
        out=self.audit(head,2)
        self.assertTrue(out["succession_ledger_valid"],out["reason"])
        self.assertEqual(out["revision"],2)
        self.assertEqual(out["consumed_nonce_count"],3)
        self.assertFalse(out["trusted_signing_time_proven"])
        self.assertFalse(out["authorization_granted"])

    def test_valid_historical_review_persisted_and_replay_denied(self):
        head=self.start()
        review=self.f.review(1,"writer-a")
        h=review.pop("history_inputs")
        out=self.append(self.event(h,head,1,"transition","2"*64),head,1)
        self.assertTrue(out["succession_ledger_valid"],out["reason"])
        head=out["ledger_head_sha256"]
        out=self.append(self.event(h,head,2,"review","3"*64,review=review),head,2)
        self.assertTrue(out["succession_ledger_valid"],out["reason"])
        head=out["ledger_head_sha256"]
        self.assertEqual(self.audit(head,3)["consumed_nonce_count"],5)
        self.assertFalse(self.append(self.event(h,head,3,"review","4"*64,review=review),
                                     head,3)["succession_ledger_valid"])

    def test_time_nonce_reuse_across_events(self):
        head=self.start()
        h=self.transition()
        self.assertFalse(self.append(self.event(h,head,1,"transition","1"*64),
                                     head,1)["succession_ledger_valid"])

    def test_transition_and_time_nonce_collision(self):
        head=self.start()
        self.assertFalse(self.append(self.event(self.transition(),head,1,"transition","a"*64),
                                     head,1)["succession_ledger_valid"])

    def test_forged_and_substituted_time_observations(self):
        event=self.event(self.gen)
        event["time_signatures"]["time-a"]="0"*128
        self.assertFalse(self.append(event)["succession_ledger_valid"])
        event=self.event(self.gen)
        event["time_claim"]["observed_unix"]-=1
        self.assertFalse(self.append(event)["succession_ledger_valid"])

    def test_future_stale_and_regressed_observation_denied(self):
        for observed in (self.now+1,self.now-301):
            self.assertFalse(self.append(self.event(self.gen,observed=observed))["succession_ledger_valid"])
        head=self.start()
        self.assertFalse(self.append(self.event(self.transition(),head,1,"transition","2"*64,
                                     observed=self.now-1),head,1)["succession_ledger_valid"])

    def test_independent_time_roster_and_external_pins(self):
        event=self.event(self.gen)
        self.assertFalse(self.append(event,time_roster_pin="f"*64)["succession_ledger_valid"])
        self.roster["organizations"]["time-a"]=self.f.old["members"]["writer-a"]["organization"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.append(self.event(self.gen))["succession_ledger_valid"])

    def test_stale_anchor_and_history_rollback_denied(self):
        head=self.start()
        self.assertFalse(self.append(self.event(self.gen))["succession_ledger_valid"])
        _,head=self.advance(head)
        self.assertFalse(self.append(self.event(self.gen,head,2,"transition","3"*64),
                                     head,2)["succession_ledger_valid"])
        self.assertFalse(self.audit(mod.GENESIS,0)["succession_ledger_valid"])

    def test_immutable_records_and_tamper_detection(self):
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM succession_evidence")
            conn.execute("DROP TRIGGER succession_no_update")
            conn.execute("UPDATE succession_evidence SET raw=x'00'")
        self.assertFalse(self.audit(head,1)["succession_ledger_valid"])

    def test_concurrent_same_anchor_one_append(self):
        conn=mod._open(self.path,True)
        conn.execute("COMMIT")
        conn.close()
        event=self.event(self.gen)
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(lambda _:self.append(event),range(2)))
        self.assertEqual(sum(r["succession_ledger_valid"] for r in result),1)


if __name__=="__main__":
    unittest.main()
