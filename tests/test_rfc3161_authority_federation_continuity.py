"""v9.4 real signed checkpoints and continuity ledger with controlled verified views."""
import copy
import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("continuity_v94","tools/rfc3161_authority_federation_continuity.py")
fixture=load("federation_fixture_v93","tests/test_rfc3161_authority_federation_checkpoint.py")
digest,roster=fixture.digest,fixture.roster


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=str(self.root/"continuity")
        self.private,self.witnesses=roster("federation")
        self.pin=mod.remote._digest(mod.federation.ROSTER_DOMAIN,self.witnesses)
        self.op,self.overseers=roster("continuity")
        self.opin=mod.remote._digest(mod.ROSTER_DOMAIN,self.overseers)
        _,over=roster("oversight")
        self.policy={"origin":{"expected_handoff_pin":digest("origin"),"witness_pin":digest("origin-roster")},
                     "oversight":over,"oversight_pin":mod.remote._digest(mod.rotation.OVERSIGHT_DOMAIN,over)}
        self.views={}
        self.sources={}
        self.head,self.count=mod.GENESIS,0
        self.sep=patch.object(mod.federation,"_separate")
        self.sep.start()
        self.addCleanup(self.sep.stop)
        self.capture=patch.object(mod.federation,"_capture",side_effect=lambda v:copy.deepcopy(self.views[v["path"]]))
        self.capture.start()
        self.addCleanup(self.capture.stop)

    def view(self,label,branch,retired):
        path=str(self.root/label)
        _,cur=roster("active-"+branch,retired)
        rh,ah=digest("rotation-"+branch),digest("review-"+branch)
        view={"path":path,"head":ah,"count":1,"source":dict(self.policy,path=path+".rot",head=rh,count=1)}
        state={"ids":set(cur["keys"])|set(retired),"keys":set(cur["keys"].values()),
               "orgs":set(cur["organizations"].values()),"retired_ids":set(retired),
               "retired_keys":{digest(x) for x in retired},"retired_orgs":{x+"-org" for x in retired},
               "used":{digest("upstream")}}
        summary={"rotation_head_sha256":rh,"rotation_event_count":1,"review_head_sha256":ah,
                 "review_event_count":1,"current_roster_sha256":mod.remote._digest(mod.rotation.generation.ROSTER_DOMAIN,cur),
                 "retired_ids":sorted(retired),"retired_keys":sorted(state["retired_keys"]),
                 "retired_organizations":sorted(state["retired_orgs"]),"review_challenges_sha256":digest("review-used")}
        self.views[path]=(summary,{1:(rh,)},{1:ah},state,{digest("review-nonce")})
        return view

    def checkpoint(self,label,branches=("a","a"),retired=("old-a","old-b"),nonce=None):
        left,right=(self.view(label+"-"+str(i),b,retired) for i,b in enumerate(branches))
        s=dict(path=str(self.root/(label+".checkpoint")),left=left,right=right,
               nonce=digest("checkpoint-"+label) if nonce is None else nonce)
        a=dict(s,witnesses=self.witnesses,witness_pin=self.pin)
        p=mod.federation.prepare_federation_checkpoint(**a)
        self.assertTrue(p["federation_checkpoint_prepared"],p["reason"])
        raw=mod.registry._canonical(p["claim"])
        out=mod.federation.record_federation_checkpoint(**a,signatures={
            k:v.sign(mod.federation.CLAIM_DOMAIN+raw).hex() for k,v in self.private.items()})
        self.assertTrue(out["federation_checkpoint_recorded"],out["reason"])
        pin=out["checkpoint_sha256"]
        self.sources[pin]=s
        return pin

    def inputs(self):
        return dict(path=self.path,head=self.head,count=self.count,sources=self.sources,
                    witnesses=self.witnesses,witness_pin=self.pin,overseers=self.overseers,overseer_pin=self.opin)

    def request(self,pin,nonce=None):
        return dict(self.inputs(),checkpoint_pin=pin,nonce=digest("continuity-"+str(self.count)) if nonce is None else nonce)

    def args(self,pin):
        a=self.request(pin)
        p=mod.prepare_federation_continuity(**a)
        self.assertTrue(p["continuity_claim_prepared"],p["reason"])
        raw=mod.registry._canonical(p["claim"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in self.op.items()}
        return a

    def advance(self,pin):
        out=mod.record_federation_continuity(**self.args(pin))
        self.assertTrue(out["continuity_checkpoint_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["external_conflict_propagation_proven"])
        self.head,self.count=out["continuity_head_sha256"],out["continuity_event_count"]
        return out

    def audit(self,**changes):
        return mod.audit_federation_continuity(**dict(self.inputs(),**changes))

    def test_conflict_sticky_after_consistent_checkpoint(self):
        self.advance(self.checkpoint("first",("a","b"),("old-a","old-b","old-c")))
        out=self.advance(self.checkpoint("second"))
        self.assertTrue(out["federation_conflict_frozen"])
        self.assertIn("old-c",out["retired_ids"])
        self.assertTrue(self.audit()["historical_rotation_conflict"])

    def test_cross_checkpoint_equivocation(self):
        self.assertFalse(self.advance(self.checkpoint("first"))["federation_conflict_frozen"])
        out=self.advance(self.checkpoint("second",("b","b")))
        self.assertTrue(out["historical_rotation_conflict"])
        self.assertTrue(out["historical_review_divergence"])

    def test_equal_checkpoint_histories_remain_consistent(self):
        self.advance(self.checkpoint("first"))
        self.assertFalse(self.advance(self.checkpoint("second"))["federation_conflict_frozen"])
        self.assertTrue(self.audit()["federation_continuity_valid"])

    def test_duplicate_and_cross_role_challenges(self):
        pin=self.checkpoint("first")
        self.advance(pin)
        self.assertFalse(mod.prepare_federation_continuity(**self.request(pin))["continuity_claim_prepared"])
        second=self.checkpoint("second",nonce=digest("continuity-0"))
        self.assertFalse(mod.prepare_federation_continuity(**self.request(second))["continuity_claim_prepared"])

    def test_bad_signature_then_genesis_retry(self):
        pin=self.checkpoint("first")
        a=self.args(pin)
        self.assertFalse(mod.record_federation_continuity(**dict(a,signatures={}))["continuity_checkpoint_recorded"])
        self.assertTrue(self.advance(pin)["federation_continuity_valid"])

    def test_independent_role_and_checkpoint_challenge(self):
        pin=self.checkpoint("first")
        self.assertFalse(mod.prepare_federation_continuity(**self.request(pin,digest("checkpoint-first")))["continuity_claim_prepared"])
        self.overseers["organizations"][next(iter(self.op))]=next(iter(self.witnesses["organizations"].values()))
        self.opin=mod.remote._digest(mod.ROSTER_DOMAIN,self.overseers)
        self.assertFalse(mod.prepare_federation_continuity(**self.request(pin))["continuity_claim_prepared"])

    def test_source_required_and_alias_denied(self):
        pin=self.checkpoint("first")
        a=self.args(pin)
        self.assertFalse(mod.record_federation_continuity(**dict(a,path=self.sources[pin]["path"]))["continuity_checkpoint_recorded"])
        self.advance(pin)
        self.assertFalse(self.audit(sources={})["federation_continuity_valid"])
        Path(self.sources[pin]["path"]).unlink()
        self.assertFalse(self.audit()["federation_continuity_valid"])

    def test_terminal_and_fence_tampering(self):
        self.advance(self.checkpoint("first"))
        self.assertFalse(self.audit(head="f"*64)["federation_continuity_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM federation_continuity")
            conn.execute("DROP TRIGGER federation_continuity_no_update")
        self.assertFalse(self.audit()["federation_continuity_valid"])


if __name__=="__main__":
    unittest.main()
