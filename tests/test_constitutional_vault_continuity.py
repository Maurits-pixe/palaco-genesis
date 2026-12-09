"""v10.5 real sealed two-generation vault history; controlled terminal replay."""
import hashlib
import importlib.util
import os
import shutil
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("continuity_v105","tools/constitutional_vault_continuity.py")
fixture=load("vault_fixture_v104","tests/test_constitutional_evidence_vault.py")


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.VaultTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.views=[]
        previous=mod.vault.GENESIS
        for g in (1,2):
            a=dict(self.f.inputs(),source=self.f.source,manifest_raw=self.f.raw,
                   generation=g,previous=previous,nonce=str(g)*64)
            p=mod.vault.prepare_custody(**a)
            self.assertTrue(p["custody_prepared"],p["reason"])
            primary=self.f.root/("primary-"+str(g)+".sqlite")
            replica=self.f.root/("replica-"+str(g)+".sqlite")
            signatures={k:v.sign(mod.vault.CLAIM_DOMAIN+mod.vault._canonical(p["claim"])).hex()
                        for k,v in self.f.private.items()}
            out=mod.vault.record_vault(**a,path=primary,signatures=signatures)
            self.assertTrue(out["vault_recorded"],out["reason"])
            shutil.copyfile(primary,replica)
            previous=out["vault_sha256"]
            self.views.append(dict(primary=str(primary),replica=str(replica),seal=previous,
                                   manifest_pin=self.f.manifest_pin,root_pin=self.f.root_pin,nonce=str(g)*64))
        self.private={k:Ed25519PrivateKey.generate() for k in ("review-a","review-b")}
        self.reviewers={"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in self.private.items()},
                        "organizations":{"review-a":"review-org-a","review-b":"review-org-b"}}
        self.pin=mod.vault._digest(mod.vault.ROSTER_DOMAIN,self.reviewers)
        self.head=previous

    def inputs(self):
        return dict(views=self.views,expected_count=2,expected_head=self.head,
                    custodians=self.f.roster,custody_pin=self.f.roster_pin,
                    reviewers=self.reviewers,reviewer_pin=self.pin,nonce="e"*64)

    def args(self):
        a=self.inputs()
        p=mod.prepare_plan(**a)
        a["plan_pin"]=p["plan_sha256"]
        p=mod.prepare_history(**a)
        self.assertTrue(p["history_prepared"],p["reason"])
        self.assertTrue(p["both_copies_verified"])
        sig={k:v.sign(mod.CLAIM_DOMAIN+mod.vault._canonical(p["claim"])).hex() for k,v in self.private.items()}
        a.update(signatures=sig,expected_review_pin=hashlib.sha256(mod.SEAL_DOMAIN+
                 mod.vault._canonical({"claim":p["claim"],"signatures":sig})).hexdigest())
        return a

    def test_dual_copy_history_verified(self):
        out=mod.audit_history(**self.args())
        self.assertTrue(out["history_valid"],out["reason"])
        self.assertTrue(out["both_copies_verified"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["external_independence_proven"])

    def test_terminal_rollback_and_missing_generation(self):
        a=self.args()
        self.assertFalse(mod.audit_history(**dict(a,expected_head=self.views[0]["seal"]))["history_valid"])
        self.assertFalse(mod.audit_history(**dict(a,views=self.views[:1]))["history_valid"])

    def test_reorder_and_nonce_reuse_denied(self):
        a=self.args()
        self.assertFalse(mod.audit_history(**dict(a,views=list(reversed(self.views))))["history_valid"])
        self.views[1]["nonce"]=self.views[0]["nonce"]
        self.assertFalse(mod.audit_history(**a)["history_valid"])

    def test_independent_plan_and_review_signatures(self):
        a=self.args()
        for change in (dict(plan_pin="f"*64),dict(expected_review_pin="f"*64),dict(signatures={})):
            self.assertFalse(mod.audit_history(**dict(a,**change))["history_valid"])

    def test_overlapping_role_denied(self):
        self.reviewers["organizations"]["review-a"]=self.f.roster["organizations"]["custodian-a"]
        self.pin=mod.vault._digest(mod.vault.ROSTER_DOMAIN,self.reviewers)
        self.assertNotIn("plan_sha256",mod.prepare_plan(**self.inputs()))

    def test_alias_or_corrupt_replica_denied(self):
        a=self.args()
        p=Path(self.views[0]["replica"])
        p.unlink()
        os.link(self.views[0]["primary"],p)
        self.assertFalse(mod.audit_history(**a)["history_valid"])
        p.unlink()
        shutil.copyfile(self.views[0]["primary"],p)
        with sqlite3.connect(p) as c:
            c.execute("DROP TRIGGER vault_chunks_update")
            c.execute("UPDATE vault_chunks SET raw=zeroblob(length(raw)) WHERE name='root.sqlite' AND part=0")
            c.execute(mod.vault.FENCES["vault_chunks_update"])
        self.assertFalse(mod.audit_history(**a)["history_valid"])

    def test_explicit_replica_recovery_without_primary(self):
        a=self.args()
        for v in self.views:
            Path(v["primary"]).unlink()
        self.assertFalse(mod.audit_history(**a)["history_valid"])
        report={"vault_replay_valid":True,"vault_integrity_valid":True,"vault_sha256":self.head,
                "generation":2,"authorization_granted":False,"release":"HOLD"}
        with patch.object(mod.vault,"replay_vault",return_value=report) as replay:
            out=mod.recover_from_replicas(**a)
        self.assertTrue(out["terminal_replay_valid"],out["reason"])
        self.assertTrue(out["replica_history_verified"])
        self.assertFalse(out["both_copies_verified"])
        self.assertEqual(replay.call_args.kwargs["path"],self.views[-1]["replica"])

    def test_actual_terminal_replay_denial_and_missing_replica(self):
        a=self.args()
        out=mod.recover_from_replicas(**a,seconds=10,memory_mib=256)
        self.assertTrue(out["replica_history_verified"],out["reason"])
        self.assertFalse(out["terminal_replay_valid"])
        Path(self.views[0]["replica"]).unlink()
        self.assertFalse(mod.recover_from_replicas(**a)["history_valid"])


if __name__=="__main__":
    unittest.main()
