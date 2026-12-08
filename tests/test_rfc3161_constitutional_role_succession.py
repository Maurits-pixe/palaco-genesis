"""v6.3 signed historical role succession and authority review regressions."""
import copy
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("role_history_v63","tools/rfc3161_constitutional_role_succession.py")
fixture=load("role_fixture_v62","tests/test_rfc3161_independent_governance_roles.py")


class RoleSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RoleTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.policy=self.f.policy
        self.trust=self.f.f.roster
        self.gov_sigs={sid:key.sign(mod.roles.POLICY_DOMAIN+mod.registry._canonical(self.policy)).hex()
                       for sid,key in self.f.gov.items()}
        self.private={**self.f.gov,**self.f.audit_keys,**self.f.f.private}
        self.old=mod._genesis(self.policy,self.f.pin)
        self.head=mod._initial_head(self.policy,self.gov_sigs,self.trust)

    def successor(self,old,role="writer",revoke="writer-a",sid="writer-c"):
        new=copy.deepcopy(old)
        new.update(revision=old["revision"]+1,previous_state_sha256=mod._pin(old))
        if sid not in self.private:
            self.private[sid]=Ed25519PrivateKey.generate()
        new["members"][sid]={"role":role,"key":self.private[sid].public_key().public_bytes_raw().hex(),
                             "organization":sid+"-org"}
        new["revoked"]=sorted(set(old["revoked"])|{revoke})
        return new

    def entry(self,old,new,head,nonce="a"*64):
        raw=mod.registry._canonical(mod._transition(old,new,head,nonce))
        def sign(state,role):
            return {sid:self.private[sid].sign(mod.TRANSITION_DOMAIN+raw).hex()
                    for sid in mod._active(state,role)["keys"]}
        return {"successor":new,"nonce":nonce,"old_governance":sign(old,"governance"),
                "new_governance":sign(new,"governance"),"old_auditors":sign(old,"auditor"),
                "new_auditors":sign(new,"auditor")}

    def args(self,entries):
        state=self.old
        head=self.head
        for e in entries:
            state=e["successor"]
            head=mod._next_head(head,e)
        return dict(genesis_policy=self.policy,genesis_policy_pin=self.f.pin,
                    genesis_trust=self.trust,genesis_trust_pin=self.f.f.pin,
                    genesis_governance_signatures=self.gov_sigs,transitions=entries,
                    expected_terminal_state_sha256=mod._pin(state),
                    expected_terminal_chain_sha256=head,expected_revision=state["revision"])

    def check(self,entries):
        return mod.verify_constitutional_role_history(**self.args(entries))

    def test_signed_writer_revocation_and_governance_rotation(self):
        new=self.successor(self.old)
        one=self.entry(self.old,new,self.head)
        final=self.successor(new,"governance","govern-a","govern-c")
        two=self.entry(new,final,mod._next_head(self.head,one),"b"*64)
        out=self.check([one,two])
        self.assertTrue(out["role_succession_history_valid"],out["reason"])
        self.assertEqual(out["revoked_ids"],["govern-a","writer-a"])
        self.assertFalse(out["role_policy_activated"])
        self.assertFalse(out["authorization_granted"])

    def test_genesis_only_and_terminal_anchor_substitution(self):
        args=self.args([])
        self.assertTrue(mod.verify_constitutional_role_history(**args)["role_succession_history_valid"])
        for field in ("genesis_policy_pin","genesis_trust_pin","expected_terminal_chain_sha256",
                      "expected_terminal_state_sha256"):
            self.assertFalse(mod.verify_constitutional_role_history(**dict(args,**{field:"f"*64}))[
                "role_succession_history_valid"])

    def test_old_new_governance_and_auditor_quorums_required(self):
        one=self.entry(self.old,self.successor(self.old),self.head)
        for field in ("old_governance","new_governance","old_auditors","new_auditors"):
            bad=copy.deepcopy(one)
            bad[field][next(iter(bad[field]))]="0"*128
            self.assertFalse(self.check([bad])["role_succession_history_valid"])

    def test_revocation_rollback_denied(self):
        new=self.successor(self.old)
        one=self.entry(self.old,new,self.head)
        final=copy.deepcopy(new)
        final.update(revision=3,previous_state_sha256=mod._pin(new),revoked=[])
        two=self.entry(new,final,mod._next_head(self.head,one),"b"*64)
        self.assertFalse(self.check([one,two])["role_succession_history_valid"])

    def test_revoked_key_and_org_cannot_return_under_alias(self):
        for field in ("key","organization"):
            new=self.successor(self.old)
            new["members"]["writer-c"][field]=self.old["members"]["writer-a"][field]
            self.assertFalse(self.check([self.entry(self.old,new,self.head)])["role_succession_history_valid"])

    def test_historical_role_reassignment_denied(self):
        new=self.successor(self.old)
        new["members"]["writer-a"]["role"]="archive"
        self.assertFalse(self.check([self.entry(self.old,new,self.head)])["role_succession_history_valid"])

    def test_nonce_replay_and_wrong_predecessor_denied(self):
        new=self.successor(self.old)
        one=self.entry(self.old,new,self.head)
        final=self.successor(new,"governance","govern-a","govern-c")
        two=self.entry(new,final,mod._next_head(self.head,one))
        self.assertFalse(self.check([one,two])["role_succession_history_valid"])
        final["previous_state_sha256"]="f"*64
        two=self.entry(new,final,mod._next_head(self.head,one),"b"*64)
        self.assertFalse(self.check([one,two])["role_succession_history_valid"])

    def test_noop_transition_denied(self):
        new=copy.deepcopy(self.old)
        new.update(revision=2,previous_state_sha256=mod._pin(self.old))
        self.assertFalse(self.check([self.entry(self.old,new,self.head)])["role_succession_history_valid"])

    def review(self,revision,writer_id):
        new=self.successor(self.old)
        one=self.entry(self.old,new,self.head)
        args=self.args([one])
        state=self.old if revision==1 else new
        terminal=args["expected_terminal_chain_sha256"]
        raw_claim=mod._review_claim(state,self.head if revision==1 else terminal,
                                    terminal,writer_id,"d"*64,"e"*64)
        sig=self.private[writer_id].sign(mod.REVIEW_DOMAIN+mod.registry._canonical(raw_claim)).hex()
        audit=mod.registry._canonical({"review":raw_claim,"writer_signature":sig})
        return dict(history_inputs=args,historical_revision=revision,writer_id=writer_id,
                    expected_evidence_sha256="d"*64,nonce="e"*64,writer_signature=sig,
                    auditor_signatures={sid:self.private[sid].sign(mod.REVIEW_DOMAIN+audit).hex()
                                       for sid in mod._active(state,"auditor")["keys"]})

    def test_revoked_writer_historical_review_not_current_authority(self):
        args=self.review(1,"writer-a")
        out=mod.verify_historical_authority_review(**args)
        self.assertTrue(out["historical_authority_review_valid"],out["reason"])
        self.assertFalse(out["writer_currently_in_active_roster"])
        self.assertFalse(out["current_writer_authority_granted"])
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertFalse(mod.verify_historical_authority_review(**self.review(2,"writer-a"))[
            "historical_authority_review_valid"])

    def test_historical_review_binding_and_auditor_forgery_denied(self):
        args=self.review(1,"writer-a")
        for change in ({"expected_evidence_sha256":"f"*64},{"nonce":"a"*64},
                       {"historical_revision":2},{"writer_signature":"0"*128},
                       {"auditor_signatures":{"audit-a":"0"*128,"audit-b":"0"*128}}):
            self.assertFalse(mod.verify_historical_authority_review(**dict(args,**change))[
                "historical_authority_review_valid"])


if __name__=="__main__":
    unittest.main()
