"""v8.9 independent signed audit continuity and cross-role challenge replay."""
import copy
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

mod=load("continuity_v89","tools/rfc3161_runtime_evidence_continuity.py")
fixture=load("runtime_fixture_v88","tests/test_rfc3161_runtime_denial_attestation.py")
digest=fixture.digest


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RuntimeTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.first=self.f.path
        self.source_pin=self.f.start()
        self.path=self.first+".audit"
        self.head,self.count=mod.GENESIS,0
        self.private,self.roster=self.f.f.f.f.f.f.f.roster("execution-auditor")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)

    def inputs(self):
        a=self.f.inputs()
        a.pop("nonce")
        a.update(path=self.path,head=self.head,count=self.count,auditors=self.roster,auditor_pin=self.pin)
        return a

    def request(self,nonce=None):
        return dict(self.inputs(),source_path=self.f.path,source_pin=self.source_pin,
                    nonce=digest("audit-"+str(self.count)) if nonce is None else nonce)

    def args(self):
        a=self.request()
        out=mod.prepare_execution_audit(**a)
        self.assertTrue(out["execution_audit_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def advance(self):
        out=mod.record_execution_audit(**self.args())
        self.assertTrue(out["execution_audit_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["execution_dispatched"])
        self.assertFalse(out["external_execution_audit_proven"])
        self.head,self.count=out["audit_head_sha256"],out["audit_event_count"]
        return out

    def new_source(self,label,nonce=None):
        self.f.path=self.first+"."+label
        self.f.nonce=digest("runtime-"+label) if nonce is None else nonce
        self.source_pin=self.f.start()

    def audit(self,**changes):
        return mod.audit_runtime_continuity(**dict(self.inputs(),**changes))

    def test_two_independent_audits_without_runtime_files(self):
        self.advance()
        self.new_source("second")
        self.advance()
        Path(self.first).unlink()
        Path(self.f.path).unlink()
        with patch.object(mod.runtime,"_probe",side_effect=AssertionError("read-only replay")):
            out=self.audit()
        self.assertTrue(out["runtime_continuity_valid"],out["reason"])
        self.assertEqual(out["consumed_challenge_count"],4)

    def test_duplicate_proof_and_stale_anchor_denied(self):
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_execution_audit(**a)["execution_audit_recorded"])
        self.assertFalse(mod.prepare_execution_audit(**self.request())["execution_audit_prepared"])
        self.assertFalse(self.audit(head="f"*64)["runtime_continuity_valid"])

    def test_runtime_challenge_cannot_reuse_prior_audit_challenge(self):
        self.advance()
        self.new_source("collision",digest("audit-0"))
        self.assertFalse(mod.prepare_execution_audit(**self.request())["execution_audit_prepared"])

    def test_audit_challenge_cannot_reuse_runtime_or_upstream(self):
        for nonce in (self.f.nonce,digest("admission-0")):
            self.assertFalse(mod.prepare_execution_audit(**self.request(nonce))["execution_audit_prepared"])

    def test_invalid_quorum_and_role_overlap(self):
        a=self.args()
        self.assertFalse(mod.record_execution_audit(**dict(a,signatures={k:"0"*128 for k in self.private}))[
            "execution_audit_recorded"])
        self.roster["organizations"][next(iter(self.private))]=next(iter(self.f.roster["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_execution_audit(**self.request())["execution_audit_prepared"])

    def test_source_pin_and_alias_denied(self):
        a=self.args()
        self.assertFalse(mod.record_execution_audit(**dict(a,source_pin="f"*64))["execution_audit_recorded"])
        self.assertFalse(mod.record_execution_audit(**dict(a,path=self.f.path))["execution_audit_recorded"])

    def test_gate_changed_denies_old_subject(self):
        self.advance()
        self.f.f.advance()
        self.assertFalse(self.audit()["runtime_continuity_valid"])

    def test_tamper_and_fence_removal_denied(self):
        self.advance()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM runtime_evidence_continuity")
            conn.execute("DROP TRIGGER runtime_continuity_no_update")
        self.assertFalse(self.audit()["runtime_continuity_valid"])


if __name__=="__main__":
    unittest.main()
