"""v10.7 real signed vaults and detached emergency/reviewer handoffs."""
import copy
import importlib.util
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("handoff_v107","tools/constitutional_emergency_custody_handoff.py")
fixture=load("succession_fixture_v106","tests/test_constitutional_custodian_succession.py")


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.rotation()
        self.prior=copy.deepcopy(self.f.args())
        self.ep,self.recovery=fixture.roster("emergency")
        self.sp,self.successor=fixture.roster("successor")
        self.recovery_pin=mod.succession._pin(self.recovery)
        self.policy_pin=mod.policy_digest(self.prior["initial_pin"],self.recovery_pin)

    def inputs(self,mode="EMERGENCY_CUSTODY"):
        if mode=="EMERGENCY_CUSTODY":
            self.f.add_vault(self.sp,self.successor)
        else:
            self.f.add_vault(self.f.np,self.f.new)
        return dict(prior=self.prior,next_view=self.f.views[-1],mode=mode,new_roster=self.successor,
                    recovery=self.recovery,recovery_pin=self.recovery_pin,policy_pin=self.policy_pin,
                    nonce="b"*64,incident_pin="c"*64)

    def args(self,mode="EMERGENCY_CUSTODY"):
        a=self.inputs(mode)
        p=mod.prepare_handoff(**a)
        self.assertTrue(p["handoff_prepared"],p["reason"])
        if mode=="EMERGENCY_CUSTODY":
            groups={"recovery":self.ep,"current_reviewers":self.f.rp,"new_custodians":self.sp}
        else:
            groups={"current_custodians":self.f.np,"old_reviewers":self.f.rp,"new_reviewers":self.sp}
        c=p["claim"]
        sig={k:fixture.sign(v,mod.CLAIM_DOMAIN,c) for k,v in groups.items()}
        return dict(a,signatures=sig,expected_handoff_pin=mod.vault._digest(
            mod.SEAL_DOMAIN,{"claim":c,"signatures":sig}))

    def test_emergency_without_old_custodian_signatures(self):
        a=self.args()
        out=mod.audit_handoff(**a)
        self.assertTrue(out["handoff_valid"],out["reason"])
        self.assertEqual(out["generation"],3)
        self.assertEqual(out["next_custody_roster_sha256"],mod.succession._pin(self.successor))
        self.assertEqual(set(out["retired_custody"]["identities"]),
                         set(self.f.f.roster["keys"])|set(self.f.new["keys"]))
        for key in ("key_loss_proven","prior_policy_publication_proven","authorization_granted",
                    "operational_revocation_enforced"):
            self.assertFalse(out[key])

    def test_reviewer_succession_preserves_custody(self):
        out=mod.audit_handoff(**self.args("REVIEWER_SUCCESSION"))
        self.assertTrue(out["handoff_valid"],out["reason"])
        self.assertEqual(out["next_custody_roster_sha256"],mod.succession._pin(self.f.new))
        self.assertEqual(out["next_review_roster_sha256"],mod.succession._pin(self.successor))
        self.assertEqual(out["retired_reviewers"]["identities"],sorted(self.f.reviewers["keys"]))

    def test_missing_signature_groups(self):
        a=self.args()
        for key in a["signatures"]:
            sig=copy.deepcopy(a["signatures"])
            sig.pop(key)
            self.assertFalse(mod.audit_handoff(**dict(a,signatures=sig))["handoff_valid"])

    def test_policy_and_handoff_pin(self):
        a=self.args()
        for change in (dict(policy_pin="f"*64),dict(expected_handoff_pin="f"*64),
                       dict(incident_pin="f"*64)):
            self.assertFalse(mod.audit_handoff(**dict(a,**change))["handoff_valid"])

    def test_retired_or_recovery_roles_rejected(self):
        a=self.inputs()
        for roster in (self.f.f.roster,self.f.new,self.recovery,self.f.reviewers):
            self.assertFalse(mod.prepare_handoff(**dict(a,new_roster=roster))["handoff_prepared"])

    def test_replayed_nonce_and_old_history_pin(self):
        a=self.args()
        self.assertFalse(mod.audit_handoff(**dict(a,nonce=self.prior["nonce"]))["handoff_valid"])
        prior=copy.deepcopy(self.prior)
        prior["expected_review_pin"]="f"*64
        self.assertFalse(mod.audit_handoff(**dict(a,prior=prior))["handoff_valid"])

    def test_missing_next_replica_and_alias(self):
        a=self.args()
        v=dict(a["next_view"],replica=a["next_view"]["primary"])
        self.assertFalse(mod.audit_handoff(**dict(a,next_view=v))["handoff_valid"])
        Path(a["next_view"]["replica"]).unlink()
        self.assertFalse(mod.audit_handoff(**a)["handoff_valid"])

    def test_wrong_mode_and_recovery_overlap(self):
        a=self.inputs("REVIEWER_SUCCESSION")
        self.assertFalse(mod.prepare_handoff(**dict(a,mode="EMERGENCY_CUSTODY"))["handoff_prepared"])
        pin=mod.succession._pin(self.f.reviewers)
        self.assertFalse(mod.prepare_handoff(**dict(a,recovery=self.f.reviewers,recovery_pin=pin,
                         policy_pin=mod.policy_digest(self.prior["initial_pin"],pin)))["handoff_prepared"])


if __name__=="__main__":
    unittest.main()
