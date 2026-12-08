"""v8.4 cross-registry checkpoints and preserved conflict evidence."""
import copy
import importlib.util
import shutil
import sqlite3
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("checkpoint_v84","tools/rfc3161_successor_cross_registry_checkpoint.py")
fixture=load("registry_fixture_v83","tests/test_rfc3161_unique_sender_successor_registry.py")
digest=fixture.fixture.digest


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RegistryTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        head=self.f.start()
        self.left=dict(path=self.f.path,head=head,count=1)
        self.right=dict(self.left,path=self.f.path+".copy")
        shutil.copyfile(self.left["path"],self.right["path"])
        self.path=self.f.path+".checkpoint"
        self.private,self.roster=self.f.f.roster("checkpoint")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.nonce=digest("checkpoint-v84")

    def prepare(self):
        return mod.prepare_successor_checkpoint(self.left,self.right,self.f.origin,self.f.roster,self.f.pin)

    def args(self):
        out=self.prepare()
        self.assertTrue(out["cross_registry_comparison_valid"],out["reason"])
        claim=mod._claim(out["views"],self.f.origin,self.f.pin,self.pin,self.nonce,
            out["cross_registry_conflict"],out["signed_history_divergence"],out["successor_registry_frozen"])
        return dict(path=self.path,left=self.left,right=self.right,origin=self.f.origin,
            registrars=self.f.roster,registrar_pin=self.f.pin,witnesses=self.roster,witness_pin=self.pin,
            nonce=self.nonce,signatures={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(claim)).hex()
                                        for k,v in self.private.items()})

    def record(self,**changes):
        return mod.record_successor_checkpoint(**dict(self.args(),**changes))

    def start(self):
        out=self.record()
        self.assertTrue(out["successor_checkpoint_recorded"],out["reason"])
        self.assertFalse(out["global_successor_uniqueness_proven"])
        self.assertFalse(out["successor_writer_activated"])
        return out

    def audit(self,pin):
        return mod.audit_successor_checkpoint(self.path,pin,self.f.origin,self.f.roster,self.f.pin,
                                              self.roster,self.pin)

    def rival(self,change=True,extend=False):
        self.f.rival(change)
        self.f.path=self.right["path"]
        if not extend:
            Path(self.f.path).unlink()
        args=self.f.args(self.left["head"] if extend else mod.successor.GENESIS,
                         1 if extend else 0,digest("second-registration"))
        out=mod.successor.register_successor(**args)
        self.assertTrue(out["successor_registry_valid"],out["reason"])
        self.right.update(head=out["registry_head_sha256"],count=out["registry_event_count"])

    def test_identical_views_checkpoint(self):
        out=self.start()
        self.assertFalse(out["cross_registry_conflict"])
        self.assertFalse(out["signed_history_divergence"])
        self.assertTrue(self.audit(out["checkpoint_sha256"])["independent_successor_checkpoint_valid"])

    def test_competing_first_selections_retained(self):
        self.rival()
        out=self.start()
        self.assertTrue(out["cross_registry_conflict"])
        self.assertTrue(out["successor_registry_frozen"])
        Path(self.left["path"]).unlink()
        Path(self.right["path"]).unlink()
        self.assertTrue(self.audit(out["checkpoint_sha256"])["successor_registry_frozen"])

    def test_same_selection_different_history_conservative_freeze(self):
        self.rival(False)
        out=self.start()
        self.assertFalse(out["cross_registry_conflict"])
        self.assertTrue(out["signed_history_divergence"])
        self.assertTrue(out["successor_registry_frozen"])

    def test_frozen_extension_preserved(self):
        self.rival(extend=True)
        out=self.start()
        self.assertTrue(out["cross_registry_conflict"])
        self.assertFalse(out["signed_history_divergence"])
        self.assertTrue(out["successor_registry_frozen"])

    def test_signature_pin_and_replay_denied(self):
        for changes in ({"witness_pin":"f"*64},{"signatures":{k:"0"*128 for k in self.private}},
                        {"nonce":self.f.nonce}):
            self.assertFalse(self.record(**changes)["successor_checkpoint_recorded"])
        self.nonce=self.f.nonce
        self.assertFalse(self.record()["successor_checkpoint_recorded"])

    def test_historical_role_overlap_denied(self):
        key=next(iter(self.roster["keys"]))
        self.roster["organizations"][key]=next(iter(self.f.roster["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.record()["successor_checkpoint_recorded"])

    def test_stale_view_and_alias_denied(self):
        self.assertFalse(self.record(path=self.left["path"])["successor_checkpoint_recorded"])
        self.assertFalse(self.record(right=self.left)["successor_checkpoint_recorded"])
        self.right["head"]="f"*64
        self.assertFalse(self.prepare()["cross_registry_comparison_valid"])

    def test_tamper_and_no_overwrite(self):
        out=self.start()
        self.assertFalse(self.record()["successor_checkpoint_recorded"])
        self.assertFalse(self.audit("f"*64)["independent_successor_checkpoint_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM successor_checkpoint")
            conn.execute("DROP TRIGGER successor_checkpoint_update")
        self.assertFalse(self.audit(out["checkpoint_sha256"])["independent_successor_checkpoint_valid"])


if __name__=="__main__":
    unittest.main()
