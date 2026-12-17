"""v8.5 historical conflict propagation and signed continuity."""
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

mod=load("continuity_v85","tools/rfc3161_successor_checkpoint_continuity.py")
fixture=load("checkpoint_fixture_v84","tests/test_rfc3161_successor_cross_registry_checkpoint.py")
digest=fixture.digest


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.CheckpointTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.path+".continuity"
        self.first=self.f.path
        self.source_pin=self.f.start()["checkpoint_sha256"]
        self.private,self.roster=self.f.f.f.roster("propagator")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.head,self.count=mod.GENESIS,0

    def audit_args(self):
        return dict(path=self.path,head=self.head,count=self.count,origin=self.f.f.origin,
            registrars=self.f.f.roster,registrar_pin=self.f.f.pin,witnesses=self.f.roster,
            witness_pin=self.f.pin,propagators=self.roster,propagation_pin=self.pin)

    def args(self,nonce=None):
        nonce=digest("propagate-"+str(self.count)) if nonce is None else nonce
        a=dict(self.audit_args(),source_path=self.f.path,source_pin=self.source_pin,nonce=nonce)
        out=mod.prepare_checkpoint_successor(**a)
        self.assertTrue(out["proposal_valid"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def record(self,**changes):
        return mod.record_checkpoint_successor(**dict(self.args(),**changes))

    def advance(self):
        out=self.record()
        self.assertTrue(out["checkpoint_successor_recorded"],out["reason"])
        self.assertFalse(out["successor_writer_activated"])
        self.assertFalse(out["external_conflict_propagation_proven"])
        self.head,self.count=out["continuity_head_sha256"],out["continuity_event_count"]
        return out

    def new_checkpoint(self,label):
        self.f.path=self.first+"."+label
        self.f.nonce=digest("checkpoint-"+label)
        self.source_pin=self.f.start()["checkpoint_sha256"]

    def audit(self,**changes):
        return mod.audit_checkpoint_continuity(**dict(self.audit_args(),**changes))

    def test_consistent_successive_checkpoints(self):
        self.advance()
        self.new_checkpoint("second")
        out=self.advance()
        self.assertFalse(out["successor_registry_frozen"])
        self.assertTrue(self.audit()["checkpoint_continuity_valid"])

    def test_conflict_sticky_after_consistent_checkpoint(self):
        self.advance()
        self.f.rival()
        self.new_checkpoint("conflict")
        out=self.advance()
        self.assertTrue(out["historical_conflict_retained"])
        self.assertEqual(len(out["blocked_successor_ids"]),2)
        shutil.copyfile(self.f.left["path"],self.f.right["path"])
        self.f.right.update(head=self.f.left["head"],count=self.f.left["count"])
        self.new_checkpoint("consistent")
        out=self.advance()
        self.assertTrue(out["successor_registry_frozen"])
        self.assertTrue(out["historical_conflict_retained"])
        self.assertEqual(len(out["blocked_successor_ids"]),2)

    def test_cross_checkpoint_equivocation_detected(self):
        self.advance()
        self.f.rival()
        shutil.copyfile(self.f.right["path"],self.f.left["path"])
        self.f.left.update(head=self.f.right["head"],count=self.f.right["count"])
        self.new_checkpoint("different-consistent")
        out=self.advance()
        self.assertTrue(out["historical_conflict_retained"])
        self.assertTrue(out["historical_divergence_retained"])

    def test_duplicate_and_consumed_nonce_denied(self):
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_checkpoint_successor(**a)["checkpoint_successor_recorded"])
        self.new_checkpoint("next")
        self.assertFalse(self.record(nonce=digest("propagate-0"))["checkpoint_successor_recorded"])

    def test_invalid_quorum_and_role_overlap(self):
        self.assertFalse(self.record(signatures={k:"0"*128 for k in self.private})["checkpoint_successor_recorded"])
        # A rejected first commit rolls back schema creation but leaves an empty file.
        with sqlite3.connect(self.path) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone())
        a=self.args()
        valid=copy.deepcopy(a)
        key=next(iter(self.roster["keys"]))
        a["propagators"]=copy.deepcopy(self.roster)
        a["propagators"]["organizations"][key]=next(iter(self.f.roster["organizations"].values()))
        a["propagation_pin"]=mod.remote._digest(mod.ROSTER_DOMAIN,a["propagators"])
        self.assertFalse(mod.record_checkpoint_successor(**a)["checkpoint_successor_recorded"])
        proposed={k:v for k,v in a.items() if k!="signatures"}
        self.assertFalse(mod.prepare_checkpoint_successor(**proposed)["proposal_valid"])
        self.assertTrue(mod.record_checkpoint_successor(**valid)["checkpoint_successor_recorded"])

    def test_replay_without_checkpoint_files(self):
        self.advance()
        self.new_checkpoint("second")
        self.advance()
        Path(self.first).unlink()
        Path(self.f.path).unlink()
        self.assertTrue(self.audit()["checkpoint_continuity_valid"])

    def test_external_anchor_alias_and_tamper(self):
        self.assertFalse(self.record(path=self.f.path)["checkpoint_successor_recorded"])
        self.advance()
        self.assertFalse(self.audit(head="f"*64)["checkpoint_continuity_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM checkpoint_continuity")
            conn.execute("DROP TRIGGER continuity_no_update")
        self.assertFalse(self.audit()["checkpoint_continuity_valid"])

    def test_capacity_fail_closed(self):
        self.advance()
        for i in range(1,mod.MAX_EVENTS):
            self.new_checkpoint("extra-"+str(i))
            self.advance()
        self.new_checkpoint("overflow")
        a=dict(self.audit_args(),source_path=self.f.path,source_pin=self.source_pin,nonce=digest("overflow"))
        self.assertFalse(mod.prepare_checkpoint_successor(**a)["proposal_valid"])
        self.assertTrue(self.audit()["checkpoint_continuity_valid"])


if __name__=="__main__":
    unittest.main()
