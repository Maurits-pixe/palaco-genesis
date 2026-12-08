"""v9.3 federation verdicts, independent signatures and local seal."""
import copy
import importlib.util
import shutil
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

mod=load("federation_v93","tools/rfc3161_authority_federation_checkpoint.py")
fixture=load("lock_fixture_v92","tests/test_rfc3161_runtime_authority_lock.py")
digest,roster=fixture.digest,fixture.roster


class FederationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=str(Path(tmp.name)/"checkpoint")
        self.private,self.roster=roster("federation")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        _,over=roster("oversight")
        policy={"origin":{"expected_handoff_pin":digest("origin"),"witness_pin":digest("origin-roster")},
                "oversight":over,"oversight_pin":mod.remote._digest(mod.rotation.OVERSIGHT_DOMAIN,over)}
        self.left={"path":"left","head":digest("review-one"),"count":1,
                   "source":dict(policy,path="left-rotation",head=digest("rotation-one"),count=1)}
        self.right=copy.deepcopy(self.left)
        self.right["path"]="right"
        self.right["source"]["path"]="right-rotation"
        _,current=roster("current",["old-a","old-b"])
        self.a=self.view(self.left,current,{1:digest("rotation-one")},{1:digest("review-one")})
        self.b=copy.deepcopy(self.a)
        self.sep=patch.object(mod,"_separate")
        self.sep.start()
        self.addCleanup(self.sep.stop)
        self.capture=patch.object(mod,"_capture",side_effect=lambda v:self.a if v["path"]=="left" else self.b)
        self.capture.start()
        self.addCleanup(self.capture.stop)

    def view(self,view,cur,rotations,reviews):
        ids=set(cur["revoked"])
        state={"ids":ids|set(cur["keys"]),"keys":set(cur["keys"].values()),
               "orgs":set(cur["organizations"].values()),"retired_ids":ids,
               "retired_keys":{digest(x) for x in ids},"retired_orgs":{x+"-org" for x in ids},
               "used":{digest("upstream")}}
        summary={"rotation_head_sha256":view["source"]["head"],"rotation_event_count":view["source"]["count"],
                 "review_head_sha256":view["head"],"review_event_count":view["count"],
                 "current_roster_sha256":mod.remote._digest(mod.rotation.generation.ROSTER_DOMAIN,cur),
                 "retired_ids":sorted(ids),"retired_keys":sorted(state["retired_keys"]),
                 "retired_organizations":sorted(state["retired_orgs"]),"review_challenges_sha256":digest("review-used")}
        return summary,{k:(v,) for k,v in rotations.items()},reviews,state,{digest("review-nonce")}

    def inputs(self):
        return dict(path=self.path,left=self.left,right=self.right,witnesses=self.roster,
                    witness_pin=self.pin,nonce=digest("federation-nonce"))

    def args(self):
        a=self.inputs()
        out=mod.prepare_federation_checkpoint(**a)
        self.assertTrue(out["federation_checkpoint_prepared"],out["reason"])
        raw=mod.registry._canonical(out["claim"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in self.private.items()}
        return a

    def start(self):
        out=mod.record_federation_checkpoint(**self.args())
        self.assertTrue(out["federation_checkpoint_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["global_authority_consensus_proven"])
        return out

    def test_identical_views_and_seal(self):
        out=self.start()
        self.assertFalse(out["federation_conflict_frozen"])
        self.assertTrue(mod.audit_federation_checkpoint(**dict(self.inputs(),expected_checkpoint_pin=out["checkpoint_sha256"]))["federation_checkpoint_valid"])

    def test_valid_prefix_extension(self):
        self.right.update(head=digest("review-two"),count=2)
        self.right["source"].update(head=digest("rotation-two"),count=2)
        _,cur=roster("next",["old-a","old-b","current-a","current-b"])
        self.b=self.view(self.right,cur,{1:digest("rotation-one"),2:digest("rotation-two")},
                         {1:digest("review-one"),2:digest("review-two")})
        out=self.start()
        self.assertFalse(out["federation_conflict_frozen"])
        self.assertIn("current-a",out["retired_ids"])

    def test_rotation_fork_and_retirement_union(self):
        self.right["source"]["head"]=digest("rival")
        _,cur=roster("rival",["old-a","old-b","rival-retired"])
        self.b=self.view(self.right,cur,{1:digest("rival")},{1:digest("review-rival")})
        out=self.start()
        self.assertTrue(out["rotation_fork_detected"])
        self.assertTrue(out["federation_conflict_frozen"])
        self.assertIn("rival-retired",out["retired_ids"])

    def test_review_divergence_without_rotation_fork(self):
        self.b[2][1]=digest("different-review")
        self.b[0]["review_head_sha256"]=digest("different-review")
        out=self.start()
        self.assertFalse(out["rotation_fork_detected"])
        self.assertTrue(out["review_divergence_detected"])

    def test_role_nonce_and_signature_rejection(self):
        a=self.args()
        self.assertFalse(mod.record_federation_checkpoint(**dict(a,signatures={}))["federation_checkpoint_recorded"])
        self.assertFalse(mod.prepare_federation_checkpoint(**dict(self.inputs(),nonce=digest("review-nonce")))["federation_checkpoint_prepared"])
        self.roster["organizations"][next(iter(self.private))]=next(iter(self.a[3]["orgs"]))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_federation_checkpoint(**self.inputs())["federation_checkpoint_prepared"])

    def test_policy_mismatch(self):
        self.right["source"]["origin"]["expected_handoff_pin"]=digest("other-origin")
        self.assertFalse(mod.prepare_federation_checkpoint(**self.inputs())["federation_checkpoint_prepared"])

    def test_seal_immutable_and_pin(self):
        pin=self.start()["checkpoint_sha256"]
        self.assertFalse(mod.record_federation_checkpoint(**self.args())["federation_checkpoint_recorded"])
        self.assertFalse(mod.audit_federation_checkpoint(**dict(self.inputs(),expected_checkpoint_pin="f"*64))["federation_checkpoint_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM authority_federation_checkpoint")
            conn.execute("DROP TRIGGER federation_no_update")
        self.assertFalse(mod.audit_federation_checkpoint(**dict(self.inputs(),expected_checkpoint_pin=pin))["federation_checkpoint_valid"])


class IntegrationTests(unittest.TestCase):
    def test_real_rotation_and_review_prefix(self):
        f=fixture.fixture.RotationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.advance()
        source=f.inputs()
        path=f.path+".reviews"
        a=dict(path=path,head=mod.lock.GENESIS,count=0,source=source,
               subject=next(iter(f.origin["witnesses"]["keys"])),nonce=digest("federation-review-1"))
        p=mod.lock.prepare_authority_review(**a)
        self.assertTrue(p["authority_review_prepared"],p["reason"])
        c=p["claim"]
        out=mod.lock.record_authority_review(**a,current_signatures=fixture.sign(f.old_private,c),
                                            oversight_signatures=fixture.sign(f.oversight_private,c))
        self.assertTrue(out["authority_review_recorded"],out["reason"])
        left=dict(path=path+".copy",head=out["review_head_sha256"],count=1,source=copy.deepcopy(source))
        shutil.copyfile(path,left["path"])
        left["source"]["path"]=source["path"]+".copy"
        shutil.copyfile(source["path"],left["source"]["path"])
        right=dict(path=path,head=out["review_head_sha256"],count=1,source=source)
        private,witnesses=roster("federation-independent")
        pin=mod.remote._digest(mod.ROSTER_DOMAIN,witnesses)
        args=dict(path=path+".checkpoint",left=left,right=right,witnesses=witnesses,witness_pin=pin,
                  nonce=digest("actual-federation"))
        p=mod.prepare_federation_checkpoint(**args)
        self.assertTrue(p["federation_checkpoint_prepared"],p["reason"])
        self.assertFalse(p["federation_conflict_frozen"])
        raw=mod.registry._canonical(p["claim"])
        out=mod.record_federation_checkpoint(**args,signatures={k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in private.items()})
        self.assertTrue(out["federation_checkpoint_recorded"],out["reason"])


if __name__=="__main__":
    unittest.main()
