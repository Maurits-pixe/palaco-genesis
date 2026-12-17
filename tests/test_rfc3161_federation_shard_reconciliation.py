"""v9.7 partition arithmetic, signed reconciliation and real registry replay."""
import copy
import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("shards_v97","tools/rfc3161_federation_shard_reconciliation.py")
fixture=load("registry_fixture_v96","tests/test_rfc3161_federation_receipt_registry.py")
digest,roster=fixture.digest,fixture.roster


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=str(self.root/"reconciliation")
        self.private,self.witnesses=roster("reconciliation")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.witnesses)
        self.context={k:None for k in mod.local.FIELDS}
        self.context.update(head=digest("source"),count=1,sources={},sender_pin=digest("sender"),
                            witness_pin=digest("witness"),overseer_pin=digest("overseer"))
        self.views=[self.view(1,1,"first"),self.view(4444,5,"last")]
        self.captures={}
        for v in self.views:
            address=next(iter(v["directory"]))
            roles=mod._merge(mod.local._directory(v["directory"],v["directory_pin"]),
                             mod._roster_sets(v["registrars"]))
            self.captures[v["path"]]=({address},{digest("used-"+address)},{digest("upstream")},
                                      ({"upstream-id"},{digest("upstream-key")},{"upstream-org"}),roles)
        for p in (patch.object(mod.receipt,"_separate"),
                  patch.object(mod,"_capture",side_effect=lambda v,c:copy.deepcopy(self.captures[v["path"]]))):
            p.start()
            self.addCleanup(p.stop)

    def view(self,m,c,label):
        recipient={"mundo":m,"citadel":c}
        _,receivers=roster(label+"-receiver")
        _,registrars=roster(label+"-registrar")
        directory={mod.local._address(recipient):{"recipient":recipient,"roster":receivers}}
        return dict(shard=mod.shard_for(recipient),path=str(self.root/label),head=digest(label),count=1,
                    directory=directory,directory_pin=mod.remote._digest(mod.local.DIRECTORY_DOMAIN,directory),
                    registrars=registrars,registrar_pin=mod.remote._digest(mod.local.ROSTER_DOMAIN,registrars))

    def inputs(self):
        p=mod.prepare_manifest(self.views,self.context)
        self.assertIn("manifest_sha256",p)
        return dict(path=self.path,views=self.views,context=self.context,manifest_pin=p["manifest_sha256"],
                    witnesses=self.witnesses,witness_pin=self.pin,nonce=digest("reconcile"))

    def args(self):
        a=self.inputs()
        p=mod.prepare_reconciliation(**a)
        self.assertTrue(p["reconciliation_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def test_namespace_exact_partition(self):
        counts={}
        for m in range(1,4445):
            for c in range(1,6):
                s=mod.shard_for({"mundo":m,"citadel":c})
                counts[s]=counts.get(s,0)+1
        self.assertEqual(len(counts),1389)
        self.assertEqual(counts[1389],12)
        self.assertTrue(all(v==16 for k,v in counts.items() if k!=1389))
        with self.assertRaises(ValueError):
            mod.shard_for({"mundo":True,"citadel":1})

    def test_complete_selected_scope_not_global(self):
        out=mod.record_reconciliation(**self.args())
        self.assertTrue(out["reconciliation_recorded"],out["reason"])
        self.assertTrue(out["selected_directory_complete"])
        self.assertFalse(out["global_distribution_complete"])
        self.assertFalse(out["authorization_granted"])
        self.views.reverse()
        self.assertTrue(mod.audit_reconciliation(**dict(self.inputs(),expected_reconciliation_pin=out["reconciliation_sha256"]))["reconciliation_valid"])

    def test_wrong_partition_and_duplicate_shard(self):
        self.views[1]["shard"]=1
        self.assertNotIn("manifest_sha256",mod.prepare_manifest(self.views,self.context))
        self.views=self.views[1:]
        self.assertNotIn("manifest_sha256",mod.prepare_manifest(self.views,self.context))

    def test_cross_shard_replay_and_role_collision(self):
        a,b=[self.captures[v["path"]] for v in self.views]
        b[1].update(a[1])
        self.assertFalse(mod.prepare_reconciliation(**self.inputs())["reconciliation_prepared"])
        b[1].difference_update(a[1])
        b[4][1].update(a[4][1])
        self.assertFalse(mod.prepare_reconciliation(**self.inputs())["reconciliation_prepared"])

    def test_partial_directory_and_independent_manifest(self):
        a=self.views[0]
        _,r=roster("missing")
        a["directory"]["1:2"]={"recipient":{"mundo":1,"citadel":2},"roster":r}
        a["directory_pin"]=mod.remote._digest(mod.local.DIRECTORY_DOMAIN,a["directory"])
        p=mod.prepare_reconciliation(**self.inputs())
        self.assertTrue(p["reconciliation_prepared"])
        self.assertEqual(p["claim"]["missing_addresses"],["1:2"])
        self.assertFalse(p["claim"]["selected_directory_complete"])
        self.assertFalse(mod.prepare_reconciliation(**dict(self.inputs(),manifest_pin="f"*64))["reconciliation_prepared"])

    def test_bad_quorum_replay_and_alias(self):
        a=self.args()
        self.assertFalse(mod.record_reconciliation(**dict(a,signatures={}))["reconciliation_recorded"])
        self.assertFalse(mod.prepare_reconciliation(**dict(self.inputs(),nonce=digest("upstream")))["reconciliation_prepared"])
        self.assertFalse(mod.prepare_reconciliation(**dict(self.inputs(),path=self.views[0]["path"]))["reconciliation_prepared"])

    def test_seal_and_fence_tampering(self):
        a=self.args()
        out=mod.record_reconciliation(**a)
        self.assertTrue(out["reconciliation_recorded"])
        self.assertFalse(mod.record_reconciliation(**a)["reconciliation_recorded"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM shard_reconciliation")
            conn.execute("DROP TRIGGER reconciliation_no_update")
        self.assertFalse(mod.audit_reconciliation(**dict(self.inputs(),expected_reconciliation_pin=out["reconciliation_sha256"]))["reconciliation_valid"])


class IntegrationTests(unittest.TestCase):
    def test_real_signed_registry_with_single_partition(self):
        f=fixture.RegistryTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.directory={"4444:5":f.directory["4444:5"]}
        f.directory_pin=mod.remote._digest(mod.local.DIRECTORY_DOMAIN,f.directory)
        f.advance()
        view={k:v for k,v in f.inputs().items() if k in mod.FIELDS}
        view["shard"]=1389
        private,witnesses=roster("reconciliation-real")
        p=patch.object(mod.receipt.continuity.federation,"_separate")
        p.start()
        self.addCleanup(p.stop)
        p=patch.object(mod.receipt.continuity.federation,"_capture",
                       side_effect=lambda v:copy.deepcopy(f.f.f.views[v["path"]]))
        p.start()
        self.addCleanup(p.stop)
        a=dict(path=f.path+".reconciliation",views=[view],context=f.context,
               manifest_pin=mod.prepare_manifest([view],f.context)["manifest_sha256"],
               witnesses=witnesses,witness_pin=mod.remote._digest(mod.ROSTER_DOMAIN,witnesses),
               nonce=digest("real-reconciliation"))
        p=mod.prepare_reconciliation(**a)
        self.assertTrue(p["reconciliation_prepared"],p["reason"])
        out=mod.record_reconciliation(**a,signatures={
            k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex() for k,v in private.items()})
        self.assertTrue(out["reconciliation_recorded"],out["reason"])
        self.assertTrue(out["selected_directory_complete"])


if __name__=="__main__":
    unittest.main()
