"""v8.8 controlled SQLite denial probes and independent witness evidence."""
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

mod=load("runtime_v88","tools/rfc3161_runtime_denial_attestation.py")
fixture=load("gate_fixture_v87","tests/test_rfc3161_successor_revocation_gate.py")
digest=fixture.digest


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.GateTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.advance()
        self.path=self.f.path+".runtime"
        self.sid=self.f.sid
        self.nonce=digest("runtime-v88")
        self.private,self.roster=self.f.f.f.f.f.f.roster("runtime-witness")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)

    def inputs(self):
        return dict(path=self.path,inputs=self.f.audit_args(),successor_id=self.sid,
                    nonce=self.nonce,witnesses=self.roster,witness_pin=self.pin)

    def args(self):
        a=self.inputs()
        out=mod.prepare_runtime_denial(**a)
        self.assertTrue(out["runtime_claim_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def start(self):
        out=mod.record_runtime_denial(**self.args())
        self.assertTrue(out["runtime_denial_recorded"],out["reason"])
        self.assertFalse(out["execution_dispatched"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["external_runtime_enforcement_proven"])
        return out["runtime_attestation_sha256"]

    def audit(self,pin,**changes):
        return mod.audit_runtime_denial(**dict(self.inputs(),expected_attestation_pin=pin,**changes))

    def test_real_probe_and_readonly_audit(self):
        before=Path(self.f.path).read_bytes()
        pin=self.start()
        self.assertEqual(Path(self.f.path).read_bytes(),before)
        with patch.object(mod,"_probe",side_effect=AssertionError("audit must be read-only")):
            out=self.audit(pin)
        self.assertTrue(out["runtime_denial_attestation_valid"],out["reason"])
        self.assertFalse(out["runtime_denial_probe_valid"])

    def test_unknown_successor_also_denied(self):
        self.sid=digest("unknown-runtime-successor")
        self.f.advance(self.sid)
        a=self.inputs()
        out=mod.prepare_runtime_denial(**a)
        self.assertTrue(out["runtime_denial_probe_valid"],out["reason"])
        self.assertEqual(out["claim"]["verdict"],"DENY_QUARANTINE")

    def test_subject_mismatch_and_nonce_replay(self):
        self.assertFalse(mod.prepare_runtime_denial(**dict(self.inputs(),successor_id=digest("other")))["runtime_claim_prepared"])
        self.assertFalse(mod.prepare_runtime_denial(**dict(self.inputs(),nonce=digest("admission-0")))["runtime_claim_prepared"])

    def test_missing_fence_stops_before_probe(self):
        with sqlite3.connect(self.f.path) as conn:
            conn.execute("DROP TRIGGER activation_no_insert")
        with patch.object(mod,"_probe") as probe:
            self.assertFalse(mod.prepare_runtime_denial(**self.inputs())["runtime_claim_prepared"])
            probe.assert_not_called()

    def test_unexpected_probe_acceptance_rolls_back(self):
        a=self.args()
        def unexpected(conn,sid):
            conn.execute("DROP TRIGGER activation_no_insert")
            mod._probe_original(conn,sid)
        before=Path(self.f.path).read_bytes()
        with patch.object(mod,"_probe_original",mod._probe,create=True),patch.object(mod,"_probe",side_effect=unexpected):
            self.assertFalse(mod.record_runtime_denial(**a)["runtime_denial_recorded"])
        self.assertEqual(Path(self.f.path).read_bytes(),before)
        self.assertFalse(Path(self.path).exists())

    def test_independent_signatures_and_alias(self):
        a=self.args()
        self.assertFalse(mod.record_runtime_denial(**dict(a,signatures={k:"0"*128 for k in self.private}))["runtime_denial_recorded"])
        self.assertFalse(mod.record_runtime_denial(**dict(a,path=self.f.path))["runtime_denial_recorded"])
        self.roster["organizations"][next(iter(self.private))]=next(iter(self.f.roster["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_runtime_denial(**self.inputs())["runtime_claim_prepared"])

    def test_stale_review_denied(self):
        self.f.f.f.new_checkpoint("runtime-next")
        self.f.f.f.advance()
        self.f.f.advance()
        self.assertFalse(mod.prepare_runtime_denial(**self.inputs())["runtime_claim_prepared"])

    def test_seal_pin_and_fences(self):
        pin=self.start()
        self.assertFalse(mod.record_runtime_denial(**self.args())["runtime_denial_recorded"])
        self.assertFalse(self.audit("f"*64)["runtime_denial_attestation_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM runtime_denial_attestation")
            conn.execute("DROP TRIGGER runtime_denial_no_update")
        self.assertFalse(self.audit(pin)["runtime_denial_attestation_valid"])


if __name__=="__main__":
    unittest.main()
