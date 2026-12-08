"""v9.0 signed runtime generation succession across real gate prefix extensions."""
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

mod=load("generation_v90","tools/rfc3161_runtime_generation_handoff.py")
fixture=load("audit_fixture_v89","tests/test_rfc3161_runtime_evidence_continuity.py")
digest=fixture.digest


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AuditTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.advance()
        self.old=copy.deepcopy(self.f.inputs())
        gate_path=self.old["inputs"]["path"]
        self.old["inputs"]["path"]=gate_path+".historical"
        shutil.copyfile(gate_path,self.old["inputs"]["path"])
        self.path=self.f.path+".handoff"
        self.private,self.roster=self.f.f.f.f.f.f.f.f.roster("generation-witness")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.nonce=digest("generation-9")
        self.f.f.f.advance()
        self.f.new_source("generation-two")
        self.f.path=self.old["path"]+".next"
        self.f.head,self.f.count=mod.audit.GENESIS,0
        self.new=self.build_audit(digest("generation-two-audit"))

    def build_audit(self,nonce):
        a=self.f.request(nonce)
        out=mod.audit.prepare_execution_audit(**a)
        self.assertTrue(out["execution_audit_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.audit.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.f.private.items()}
        out=mod.audit.record_execution_audit(**a)
        self.assertTrue(out["execution_audit_recorded"],out["reason"])
        self.f.head,self.f.count=out["audit_head_sha256"],out["audit_event_count"]
        return copy.deepcopy(self.f.inputs())

    def inputs(self):
        return dict(path=self.path,old=self.old,new=self.new,witnesses=self.roster,
                    witness_pin=self.pin,nonce=self.nonce)

    def args(self):
        a=self.inputs()
        out=mod.prepare_runtime_generation_handoff(**a)
        self.assertTrue(out["runtime_generation_handoff_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def start(self):
        out=mod.record_runtime_generation_handoff(**self.args())
        self.assertTrue(out["runtime_generation_handoff_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["generation_writer_activated"])
        return out["handoff_sha256"]

    def audit(self,pin):
        return mod.audit_runtime_generation_handoff(**dict(self.inputs(),expected_handoff_pin=pin))

    def test_signed_generation_extension(self):
        pin=self.start()
        self.assertTrue(self.audit(pin)["runtime_generation_handoff_valid"])
        with sqlite3.connect(self.path) as conn:
            c=mod.json.loads(conn.execute("SELECT raw FROM runtime_generation_handoff").fetchone()[0])["claim"]
        self.assertEqual(c["predecessor"]["blocked_successor_ids"],c["successor"]["blocked_successor_ids"])
        self.assertGreater(c["successor"]["review_event_count"],c["predecessor"]["review_event_count"])

    def test_reverse_and_same_generation_denied(self):
        for changes in ({"old":self.new,"new":self.old},{"new":self.old}):
            self.assertFalse(mod.prepare_runtime_generation_handoff(**dict(self.inputs(),**changes))[
                "runtime_generation_handoff_prepared"])

    def test_cross_generation_audit_challenge_reuse_denied(self):
        self.f.path=self.new["path"]+".replay"
        self.f.head,self.f.count=mod.audit.GENESIS,0
        self.new=self.build_audit(digest("audit-0"))
        self.assertFalse(mod.prepare_runtime_generation_handoff(**self.inputs())["runtime_generation_handoff_prepared"])

    def test_handoff_challenge_replay_and_role_overlap(self):
        self.nonce=digest("audit-0")
        self.assertFalse(mod.prepare_runtime_generation_handoff(**self.inputs())["runtime_generation_handoff_prepared"])
        self.nonce=digest("fresh")
        self.roster["organizations"][next(iter(self.private))]=next(iter(self.f.roster["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_runtime_generation_handoff(**self.inputs())["runtime_generation_handoff_prepared"])

    def test_bad_signatures_and_alias_denied(self):
        a=self.args()
        self.assertFalse(mod.record_runtime_generation_handoff(**dict(a,signatures={k:"0"*128 for k in self.private}))[
            "runtime_generation_handoff_recorded"])
        self.assertFalse(mod.record_runtime_generation_handoff(**dict(a,path=self.old["path"]))[
            "runtime_generation_handoff_recorded"])

    def test_source_pin_and_policy_change_denied(self):
        bad=copy.deepcopy(self.new)
        bad["head"]="f"*64
        self.assertFalse(mod.prepare_runtime_generation_handoff(**dict(self.inputs(),new=bad))["runtime_generation_handoff_prepared"])
        bad=copy.deepcopy(self.new)
        bad["auditor_pin"]="f"*64
        self.assertFalse(mod.prepare_runtime_generation_handoff(**dict(self.inputs(),new=bad))["runtime_generation_handoff_prepared"])

    def test_source_missing_and_seal_tamper(self):
        pin=self.start()
        self.assertFalse(self.audit("f"*64)["runtime_generation_handoff_valid"])
        Path(self.old["path"]).unlink()
        self.assertFalse(self.audit(pin)["runtime_generation_handoff_valid"])

    def test_no_overwrite_and_immutable_fence(self):
        pin=self.start()
        self.assertFalse(mod.record_runtime_generation_handoff(**self.args())["runtime_generation_handoff_recorded"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM runtime_generation_handoff")
            conn.execute("DROP TRIGGER generation_handoff_no_update")
        self.assertFalse(self.audit(pin)["runtime_generation_handoff_valid"])


if __name__=="__main__":
    unittest.main()
