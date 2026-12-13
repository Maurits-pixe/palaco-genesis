"""v11.0 persistent conflict reconstruction using genuine signed v10.9 fixtures."""
import copy
import importlib.util
import shutil
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("continuity_v110","tools/constitutional_recovery_conflict_continuity.py")
fixture=load("fork_fixture_v109","tests/test_constitutional_recovery_fork_checkpoint.py")


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ForkTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.cfg={k:v for k,v in self.f.inputs().items() if k not in ("path","views","nonce")}
        self.path=str(self.f.root/"continuity.sqlite")
        o=mod.prepare_origin(**self.cfg)
        self.assertTrue(o["history_valid"],o["reason"])
        self.start=o["ledger_head_sha256"]
        self.head,self.count,self.history=self.start,0,[]

    def current(self):
        return dict(self.cfg,path=self.path,head=self.head,count=self.count,history=self.history)

    def signed(self,views=None,nonce="9"*64):
        a=dict(self.current(),views=views if views is not None else self.f.views,nonce=nonce)
        p=mod.prepare_observation(**a)
        self.assertTrue(p["observation_prepared"],p["reason"])
        a["signatures"]=fixture.fixture.fixture.sign(self.f.private,mod.CLAIM_DOMAIN,p["claim"])
        return a

    def append(self,views=None,nonce="9"*64):
        a=self.signed(views,nonce)
        out=mod.record_observation(**a)
        self.assertTrue(out["observation_recorded"],out["reason"])
        self.head,self.count=out["ledger_head_sha256"],out["event_count"]
        self.history=self.history+[copy.deepcopy(a["views"])]
        return out

    def test_genesis_read_only(self):
        self.assertTrue(mod.audit_history(**self.current())["history_valid"])
        self.assertFalse(Path(self.path).exists())

    def test_fork_sticky_after_identical(self):
        self.f.divergent()
        self.assertTrue(self.append()["historical_conflict_recorded"])
        same=copy.deepcopy(self.f.right)
        same["path"]=str(self.f.root/"same.sqlite")
        shutil.copyfile(self.f.right["path"],same["path"])
        out=self.append([self.f.right,same],"8"*64)
        self.assertTrue(out["historical_conflict_recorded"])
        self.assertTrue(mod.audit_history(**self.current())["historical_conflict_recorded"])
        self.assertFalse(out["authorization_granted"])

    def test_identical_hold_not_conflict(self):
        out=self.append()
        self.assertFalse(out["historical_conflict_recorded"])
        self.assertEqual(out["release"],"HOLD")

    def test_duplicate_pair_and_nonce(self):
        self.append()
        for nonce in ("9"*64,"8"*64):
            p=mod.prepare_observation(**dict(self.current(),views=list(reversed(self.f.views)),nonce=nonce))
            self.assertFalse(p["observation_prepared"])

    def test_stale_anchor_and_missing_source(self):
        self.append()
        self.assertFalse(mod.audit_history(**dict(self.current(),head=self.start))["history_valid"])
        Path(self.f.right["path"]).unlink()
        self.assertFalse(mod.audit_history(**self.current())["history_valid"])

    def test_wrong_signatures(self):
        a=self.signed()
        self.assertFalse(mod.record_observation(**dict(a,signatures={}))["observation_recorded"])
        self.assertTrue(mod.audit_history(**self.current())["history_valid"])
        self.assertTrue(mod.record_observation(**a)["observation_recorded"])

    def test_rollback_copy(self):
        self.f.divergent()
        self.append()
        backup=self.path+".bak"
        shutil.copyfile(self.path,backup)
        same=copy.deepcopy(self.f.right)
        same["path"]=str(self.f.root/"same.sqlite")
        shutil.copyfile(self.f.right["path"],same["path"])
        self.append([self.f.right,same],"8"*64)
        self.assertFalse(mod.audit_history(**dict(self.current(),path=backup))["history_valid"])

    def test_fences_and_tamper(self):
        self.append()
        with sqlite3.connect(self.path) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("DELETE FROM conflict_events")
            c.execute("DROP TRIGGER conflict_no_update")
            c.execute("UPDATE conflict_events SET raw=x'00'")
        self.assertFalse(mod.audit_history(**self.current())["history_valid"])

    def test_compare_and_swap(self):
        a=self.signed()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:mod.record_observation(**a),range(2)))
        self.assertEqual(sum(x["observation_recorded"] for x in outcomes),1)

    def test_alias_and_roles(self):
        self.assertFalse(mod.prepare_observation(**dict(self.current(),path=self.f.left["path"],
                         views=self.f.views,nonce="9"*64))["observation_prepared"])
        self.assertFalse(mod.prepare_origin(**dict(self.cfg,witnesses=self.f.f.recovery,
                         witness_pin=self.f.f.recovery_pin))["history_valid"])


if __name__=="__main__":
    unittest.main()
