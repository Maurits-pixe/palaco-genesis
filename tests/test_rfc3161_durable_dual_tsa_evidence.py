"""v6.6 self-contained dual TSA archive and fork quarantine regressions."""
import copy
import hashlib
import importlib.util
import sqlite3
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("dual_tsa_v66","tools/rfc3161_durable_dual_tsa_evidence.py")
fixture=load("temporal_anchor_fixture_v65","tests/test_rfc3161_constitutional_temporal_anchoring.py")


class DurableTsaTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.TemporalAnchorTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.f.path+".tsa"
        self.args=self.f.inputs()

    def append(self,args=None,head=mod.GENESIS,count=0):
        return mod.record_dual_tsa_evidence(self.path,head,count,self.args if args is None else args)

    def audit(self,head,count):
        a=self.args
        return mod.audit_dual_tsa_evidence(self.path,head,count,a["genesis_policy_pin"],
            a["genesis_trust_pin"],a["time_roster"],a["time_roster_pin"],a["tsa_policy"],
            a["expected_tsa_policy_pin"])

    def start(self):
        out=self.append()
        self.assertTrue(out["dual_tsa_evidence_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        return out["evidence_head_sha256"]

    def resign(self,args,head,count,h,nonce):
        args=copy.deepcopy(args)
        args.update(head=head,count=count,challenge=nonce)
        imprint=mod.anchor._imprint(head,count,args["genesis_policy_pin"],args["genesis_trust_pin"],
            args["time_roster_pin"],h["expected_terminal_state_sha256"],h["expected_terminal_chain_sha256"],
            args["expected_tsa_policy_pin"],args["start_unix"],args["end_unix"],nonce)
        for sid,f in self.f.tsa.items():
            raw,token,_=fixture.cms.fixture(f.f.tsa_key,f.f.ski,imprint=bytes.fromhex(imprint))
            args["tsa_evidence"][sid]["gate"].update(raw_response=raw,
                expected_response_sha256=hashlib.sha256(raw).hexdigest(),
                expected_token_sha256=hashlib.sha256(token).hexdigest(),expected_imprint_sha256=imprint)
        return args

    def test_self_contained_audit_after_source_removed(self):
        head=self.start()
        Path(self.args["path"]).unlink()
        out=self.audit(head,1)
        self.assertTrue(out["dual_tsa_evidence_ledger_valid"],out["reason"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["external_time_anchor_published"])

    def test_stale_evidence_anchor_and_replayed_challenge(self):
        head=self.start()
        self.assertFalse(self.append()["dual_tsa_evidence_recorded"])
        self.assertFalse(self.append(head=head,count=1)["dual_tsa_evidence_recorded"])
        self.assertFalse(self.audit(mod.GENESIS,0)["dual_tsa_evidence_ledger_valid"])

    def test_same_history_new_timestamp_not_fork(self):
        head=self.start()
        new=self.resign(self.args,self.args["head"],1,self.f.f.gen,"e"*64)
        out=self.append(new,head,1)
        self.assertTrue(out["dual_tsa_evidence_recorded"],out["reason"])
        self.assertFalse(out["temporal_split_view_detected"])
        self.assertEqual(self.audit(out["evidence_head_sha256"],2)["consumed_challenge_count"],2)

    def test_verified_fork_persists_and_freezes(self):
        head=self.start()
        f=self.f.f
        f.path+=".fork"
        rival=f.append(f.event(f.gen,nonce="9"*64))
        self.assertTrue(rival["succession_ledger_valid"],rival["reason"])
        new=self.resign(self.args,rival["ledger_head_sha256"],1,f.gen,"e"*64)
        new["path"]=f.path
        out=self.append(new,head,1)
        self.assertTrue(out["dual_tsa_evidence_recorded"],out["reason"])
        self.assertTrue(out["temporal_split_view_detected"])
        self.assertEqual(out["divergence_event_index"],1)
        terminal=out["evidence_head_sha256"]
        self.assertTrue(self.audit(terminal,2)["temporal_quarantine_active"])
        self.assertFalse(self.append(head=terminal,count=2)["dual_tsa_evidence_recorded"])

    def test_valid_source_extension_not_fork(self):
        head=self.start()
        h,source=self.f.f.advance(self.args["head"])
        new=self.resign(self.args,source,2,h,"e"*64)
        out=self.append(new,head,1)
        self.assertTrue(out["dual_tsa_evidence_recorded"],out["reason"])
        self.assertFalse(out["temporal_split_view_detected"])
        self.assertFalse(self.audit(out["evidence_head_sha256"],2)["temporal_quarantine_active"])

    def test_forged_der_and_missing_token_denied(self):
        args=copy.deepcopy(self.args)
        args["tsa_evidence"]["tsa-a"]["gate"]["raw_response"]=b"bad"
        self.assertFalse(self.append(args)["dual_tsa_evidence_recorded"])
        args=copy.deepcopy(self.args)
        args["tsa_evidence"].pop("tsa-b")
        self.assertFalse(self.append(args)["dual_tsa_evidence_recorded"])

    def test_immutable_records_and_tamper_detected(self):
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM dual_tsa_evidence")
            conn.execute("DROP TRIGGER dual_tsa_no_update")
            conn.execute("UPDATE dual_tsa_evidence SET raw=x'00'")
        self.assertFalse(self.audit(head,1)["dual_tsa_evidence_ledger_valid"])

    def test_original_source_path_denied(self):
        self.assertFalse(mod.record_dual_tsa_evidence(self.args["path"],mod.GENESIS,0,self.args)[
            "dual_tsa_evidence_recorded"])


if __name__=="__main__":
    unittest.main()
