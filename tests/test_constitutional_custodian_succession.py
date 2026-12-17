"""v10.6 actual vault seals and historical custody key succession."""
import copy
import importlib.util
import shutil
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("succession_v106","tools/constitutional_custodian_succession.py")
fixture=load("vault_fixture_v104","tests/test_constitutional_evidence_vault.py")


def roster(prefix):
    private={prefix+"-"+s:Ed25519PrivateKey.generate() for s in ("a","b")}
    return private,{"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in private.items()},
                    "organizations":{k:k+"-org" for k in private}}


def sign(private,domain,c):
    return {k:v.sign(domain+mod.vault._canonical(c)).hex() for k,v in private.items()}


class SuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.VaultTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.rp,self.reviewers=roster("review")
        self.np,self.new=roster("new")
        self.views=[]
        self.transitions=[]
        self.head=mod.vault.GENESIS
        self.transition_head=mod.GENESIS
        self.add_vault(self.f.private,self.f.roster)

    def inputs(self):
        return dict(views=self.views,transitions=self.transitions,initial=self.f.roster,
                    initial_pin=self.f.roster_pin,reviewers=self.reviewers,reviewer_pin=mod._pin(self.reviewers),
                    nonce="e"*64,expected_count=len(self.views),expected_head=self.head)

    def add_vault(self,private,custodians):
        g=len(self.views)+1
        a=dict(self.f.inputs(),source=self.f.source,manifest_raw=self.f.raw,generation=g,
               previous=self.head,roster=custodians,roster_pin=mod._pin(custodians),nonce=str(g)*64)
        p=mod.vault.prepare_custody(**a)
        self.assertTrue(p["custody_prepared"],p["reason"])
        path=self.f.root/("vault-"+str(g)+".sqlite")
        replica=self.f.root/("replica-"+str(g)+".sqlite")
        out=mod.vault.record_vault(**a,path=path,signatures=sign(private,mod.vault.CLAIM_DOMAIN,p["claim"]))
        self.assertTrue(out["vault_recorded"],out["reason"])
        shutil.copyfile(path,replica)
        self.head=out["vault_sha256"]
        self.views.append(dict(primary=str(path),replica=str(replica),seal=self.head,
                               manifest_pin=self.f.manifest_pin,root_pin=self.f.root_pin,nonce=str(g)*64))

    def rotation(self):
        p=mod.prepare_transition(**self.inputs(),new_roster=self.new,transition_nonce="a"*64,
                                 expected_transition_head=self.transition_head)
        self.assertTrue(p["transition_prepared"],p["reason"])
        c=p["claim"]
        e={"generation":2,"new_roster":self.new,"nonce":"a"*64,"claim":c,
           "old_signatures":sign(self.f.private,mod.TRANSITION_DOMAIN,c),
           "new_signatures":sign(self.np,mod.TRANSITION_DOMAIN,c),
           "review_signatures":sign(self.rp,mod.TRANSITION_DOMAIN,c)}
        self.transitions.append(e)
        self.transition_head=mod.vault._digest(mod.TRANSITION_SEAL,e)
        self.add_vault(self.np,self.new)

    def args(self):
        a=self.inputs()
        p=mod.prepare_plan(**a)
        self.assertIn("plan_sha256",p,p["reason"])
        a.update(plan_pin=p["plan_sha256"],expected_transition_head=self.transition_head)
        p=mod.prepare_succession(**a)
        self.assertTrue(p["succession_prepared"],p["reason"])
        sig=sign(self.rp,mod.REVIEW_DOMAIN,p["claim"])
        a.update(signatures=sig,expected_review_pin=mod.vault._digest(mod.REVIEW_SEAL,
                 {"claim":p["claim"],"signatures":sig}))
        return a

    def test_real_rotated_history(self):
        self.rotation()
        out=mod.audit_succession(**self.args())
        self.assertTrue(out["succession_valid"],out["reason"])
        self.assertEqual(out["retired"]["identities"],sorted(self.f.roster["keys"]))
        self.assertEqual(out["current_roster_sha256"],mod._pin(self.new))
        self.assertFalse(out["operational_revocation_enforced"])
        self.assertFalse(out["authorization_granted"])

    def test_unrotated_history(self):
        self.add_vault(self.f.private,self.f.roster)
        self.assertTrue(mod.audit_succession(**self.args())["succession_valid"])

    def test_all_three_quorums_required(self):
        self.rotation()
        a=self.args()
        for key in ("old_signatures","new_signatures","review_signatures"):
            events=copy.deepcopy(self.transitions)
            events[0][key]={}
            self.assertFalse(mod.audit_succession(**dict(a,transitions=events))["succession_valid"])

    def test_retired_identity_key_and_organization_never_reused(self):
        self.rotation()
        for field in ("keys","organizations","identity"):
            _,candidate=roster("third")
            if field=="identity":
                x=next(iter(candidate["keys"]))
                y=next(iter(self.f.roster["keys"]))
                candidate["keys"][y]=candidate["keys"].pop(x)
                candidate["organizations"][y]=candidate["organizations"].pop(x)
            else:
                x=next(iter(candidate[field]))
                candidate[field][x]=next(iter(self.f.roster[field].values()))
            p=mod.prepare_transition(**self.inputs(),new_roster=candidate,transition_nonce="b"*64,
                                     expected_transition_head=self.transition_head)
            self.assertFalse(p["transition_prepared"])

    def test_reviewer_overlap_and_nonce(self):
        for new,n in ((self.reviewers,"a"*64),(self.new,"1"*64),(self.new,"e"*64)):
            self.assertFalse(mod.prepare_transition(**self.inputs(),new_roster=new,transition_nonce=n,
                expected_transition_head=self.transition_head)["transition_prepared"])

    def test_old_roster_cannot_sign_new_generation(self):
        self.rotation()
        v=self.views.pop()
        self.head=self.views[-1]["seal"]
        # Remove new archive files so the old roster can create a competing generation.
        Path(v["primary"]).unlink()
        Path(v["replica"]).unlink()
        self.add_vault(self.f.private,self.f.roster)
        a=self.inputs()
        p=mod.prepare_plan(**a)
        self.assertIn("plan_sha256",p)
        self.assertFalse(mod.prepare_succession(**a,plan_pin=p["plan_sha256"],
                         expected_transition_head=self.transition_head)["succession_prepared"])

    def test_independent_anchors_and_missing_transition(self):
        self.rotation()
        a=self.args()
        for change in (dict(plan_pin="f"*64),dict(expected_transition_head=mod.GENESIS),
                       dict(expected_review_pin="f"*64),dict(transitions=[])):
            self.assertFalse(mod.audit_succession(**dict(a,**change))["succession_valid"])

    def test_missing_replica_and_generation_rollback(self):
        self.rotation()
        a=self.args()
        self.assertFalse(mod.audit_succession(**dict(a,views=self.views[:1]))["succession_valid"])
        Path(self.views[0]["replica"]).unlink()
        self.assertFalse(mod.audit_succession(**a)["succession_valid"])


if __name__=="__main__":
    unittest.main()
