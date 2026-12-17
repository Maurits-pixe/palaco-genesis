"""v6.5 real restricted CMS tokens, independent CA and time-roster signatures."""
import copy
import hashlib
import importlib.util
import unittest
from datetime import datetime,timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("temporal_v65","tools/rfc3161_constitutional_temporal_anchoring.py")
fixture=load("temporal_v64_fixture","tests/test_rfc3161_durable_constitutional_succession.py")
ocsp=load("ocsp_fixture_v29","tests/test_rfc3161_ocsp_crl_crosscheck.py")
cms=load("cms_fixture_v27","tests/test_rfc3161_cms_signer_verification.py")


class TemporalAnchorTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.TemporalSuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.t=int(datetime(2026,12,5,7,tzinfo=timezone.utc).timestamp())
        self.f.now=self.t-60
        self.head=self.f.start()
        self.tsa={}
        self.policy={}
        for sid in ("tsa-a","tsa-b"):
            f=ocsp.IssuerOcspCrosscheckTests()
            f.setUp()
            self.tsa[sid]=f
            self.policy[sid]={"organization":sid+"-org","oid":"1.2.3",
                "root_sha256":f.inputs["expected_trust_root_sha256"],
                "leaf_sha256":f.inputs["expected_tsa_certificate_sha256"],
                "root_spki":mod._spki(x509.load_der_x509_certificate(f.f.root)),
                "leaf_spki":mod._spki(x509.load_der_x509_certificate(f.f.tsa))}
        self.pin=mod.remote._digest(mod.POLICY_DOMAIN,self.policy)

    def inputs(self,start=None,end=None):
        start=self.t-30 if start is None else start
        end=self.t+30 if end is None else end
        h=self.f.gen
        imprint=mod._imprint(self.head,1,h["genesis_policy_pin"],h["genesis_trust_pin"],self.f.pin,
               h["expected_terminal_state_sha256"],h["expected_terminal_chain_sha256"],self.pin,
               start,end,"d"*64)
        items={}
        for sid,f in self.tsa.items():
            raw,token,_=cms.fixture(f.f.tsa_key,f.f.ski,imprint=bytes.fromhex(imprint))
            gate=dict(f.inputs,raw_response=raw,expected_response_sha256=hashlib.sha256(raw).hexdigest(),
                     expected_token_sha256=hashlib.sha256(token).hexdigest(),expected_imprint_sha256=imprint,
                     externally_pinned_evaluation_unix=self.t)
            items[sid]={"gate":gate,"ocsp_der":f.ocsp,"ocsp_pin":hashlib.sha256(f.ocsp).hexdigest()}
        return dict(path=self.f.path,head=self.head,count=1,genesis_policy_pin=h["genesis_policy_pin"],
              genesis_trust_pin=h["genesis_trust_pin"],time_roster=self.f.roster,time_roster_pin=self.f.pin,
              tsa_policy=self.policy,expected_tsa_policy_pin=self.pin,start_unix=start,end_unix=end,
              challenge="d"*64,tsa_evidence=items)

    def check(self,**changes):
        return mod.verify_dual_constitutional_temporal_anchor(**dict(self.inputs(),**changes))

    def test_two_independent_real_cms_tokens_stay_hold(self):
        out=self.check()
        self.assertTrue(out["dual_tsa_anchor_review_valid"],out["reason"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["trusted_signing_time_proven"])

    def test_wrong_ledger_challenge_and_policy_pin_denied(self):
        for changes in ({"head":"f"*64},{"challenge":"e"*64},{"expected_tsa_policy_pin":"f"*64}):
            self.assertFalse(self.check(**changes)["dual_tsa_anchor_review_valid"])

    def test_shared_ca_or_key_rejected(self):
        p=copy.deepcopy(self.policy)
        p["tsa-b"]["root_spki"]=p["tsa-a"]["root_spki"]
        self.assertFalse(self.check(tsa_policy=p,expected_tsa_policy_pin=mod.remote._digest(
            mod.POLICY_DOMAIN,p))["dual_tsa_anchor_review_valid"])

    def test_missing_and_forged_token_denied(self):
        args=self.inputs()
        args["tsa_evidence"].pop("tsa-b")
        self.assertFalse(mod.verify_dual_constitutional_temporal_anchor(**args)["dual_tsa_anchor_review_valid"])
        args=self.inputs()
        gate=args["tsa_evidence"]["tsa-b"]["gate"]
        raw=gate["raw_response"][:-1]+bytes([gate["raw_response"][-1]^1])
        gate.update(raw_response=raw,expected_response_sha256=hashlib.sha256(raw).hexdigest())
        self.assertFalse(mod.verify_dual_constitutional_temporal_anchor(**args)["dual_tsa_anchor_review_valid"])

    def test_wrong_revocation_and_evaluation_time_denied(self):
        for field in ("ocsp_pin","evaluation"):
            args=self.inputs()
            item=args["tsa_evidence"]["tsa-a"]
            if field=="ocsp_pin":
                item[field]="f"*64
            else:
                item["gate"]["externally_pinned_evaluation_unix"]-=1
            self.assertFalse(mod.verify_dual_constitutional_temporal_anchor(**args)["dual_tsa_anchor_review_valid"])

    def test_window_excludes_token_or_precedes_observation(self):
        for start,end in ((self.t+1,self.t+20),(self.t-61,self.t+20),(self.t,self.t+301)):
            self.assertFalse(mod.verify_dual_constitutional_temporal_anchor(
                **self.inputs(start,end))["dual_tsa_anchor_review_valid"])

    def test_tsa_organization_overlap_denied(self):
        self.policy["tsa-a"]["organization"]=self.f.roster["organizations"]["time-a"]
        self.pin=mod.remote._digest(mod.POLICY_DOMAIN,self.policy)
        self.assertFalse(self.check()["dual_tsa_anchor_review_valid"])

    def roster_inputs(self):
        old={"revision":1,"previous_sha256":"0"*64,"revoked":[],
             "members":{sid:{"key":key,"organization":self.f.roster["organizations"][sid]}
                        for sid,key in self.f.roster["keys"].items()}}
        old_pin=mod.remote._digest(mod.authority.ROSTER_DOMAIN,old)
        new=copy.deepcopy(old)
        new.update(revision=2,previous_sha256=old_pin,revoked=["time-a"])
        key=Ed25519PrivateKey.generate()
        new["members"]["time-c"]={"key":key.public_key().public_bytes_raw().hex(),
                                  "organization":"time-c-org"}
        new_pin=mod.remote._digest(mod.authority.ROSTER_DOMAIN,new)
        nonce="e"*64
        raw=mod.registry._canonical(mod.authority._transition(old_pin,new_pin,1,2,nonce))
        private=dict(self.f.private,**{"time-c":key})
        sign=lambda ids:{sid:private[sid].sign(mod.authority.TRANSITION_DOMAIN+raw).hex() for sid in ids}
        claim={"schema_version":"6.5.0","ledger_head_sha256":self.head,"ledger_event_count":1,
               "original_time_roster_sha256":self.f.pin,"previous_roster_sha256":old_pin,
               "successor_roster_sha256":new_pin,"challenge_sha256":nonce}
        review=mod.registry._canonical(claim)
        f=self.f.f
        role_sign=lambda role:{sid:f.private[sid].sign(mod.TIME_TRANSITION_DOMAIN+review).hex()
                               for sid in mod.ledger.history._active(f.old,role)["keys"]}
        return dict(path=self.f.path,head=self.head,count=1,
            genesis_policy_pin=self.f.gen["genesis_policy_pin"],genesis_trust_pin=self.f.gen["genesis_trust_pin"],
            time_roster=self.f.roster,time_roster_pin=self.f.pin,previous=old,successor=new,
            previous_pin=old_pin,successor_pin=new_pin,challenge=nonce,
            old_signatures=sign(("time-a","time-b")),new_signatures=sign(("time-b","time-c")),
            governance_signatures=role_sign("governance"),auditor_signatures=role_sign("auditor"))

    def test_time_roster_successor_requires_four_quorums(self):
        args=self.roster_inputs()
        out=mod.verify_time_roster_successor(**args)
        self.assertTrue(out["time_roster_succession_review_valid"],out["reason"])
        self.assertFalse(out["role_policy_activated"])
        for field in ("old_signatures","new_signatures","governance_signatures","auditor_signatures"):
            bad=copy.deepcopy(args)
            bad[field][next(iter(bad[field]))]="0"*128
            self.assertFalse(mod.verify_time_roster_successor(**bad)["time_roster_succession_review_valid"])

    def test_time_roster_anchor_substitution_and_replay_denied(self):
        args=self.roster_inputs()
        for change in ({"successor_pin":"f"*64},{"challenge":"1"*64},{"head":"f"*64}):
            self.assertFalse(mod.verify_time_roster_successor(**dict(args,**change))[
                "time_roster_succession_review_valid"])


if __name__=="__main__":
    unittest.main()
