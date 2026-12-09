"""v9.8 Merkle proofs and signed child reconciliation with controlled upstream capture."""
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

mod=load("aggregation_v98","tools/rfc3161_federation_merkle_aggregation.py")
fixture=load("shard_fixture_v97","tests/test_rfc3161_federation_shard_reconciliation.py")
digest,roster=fixture.digest,fixture.roster


class AggregationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReconciliationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.context=self.f.context
        self.path=str(self.f.root/"aggregation")
        self.private,self.witnesses=roster("aggregate")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.witnesses)
        for p in (patch.object(mod.receipt,"_separate"),
                  patch.object(mod.shards,"_capture",side_effect=lambda v,c:copy.deepcopy(self.f.captures[v["path"]]))):
            p.start()
            self.addCleanup(p.stop)
        self.children=[self.child([v],str(i)) for i,v in enumerate(self.f.views)]

    def child(self,views,label):
        private,witnesses=roster("child-"+label)
        a=dict(path=str(self.f.root/("child-"+label)),views=views,context=self.context,
               manifest_pin=mod.shards.prepare_manifest(views,self.context)["manifest_sha256"],
               witnesses=witnesses,witness_pin=mod.remote._digest(mod.shards.ROSTER_DOMAIN,witnesses),
               nonce=digest("child-"+label))
        p=mod.shards.prepare_reconciliation(**a)
        self.assertTrue(p["reconciliation_prepared"],p["reason"])
        out=mod.shards.record_reconciliation(**a,signatures={
            k:v.sign(mod.shards.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex() for k,v in private.items()})
        self.assertTrue(out["reconciliation_recorded"],out["reason"])
        a.pop("context")
        a["pin"]=out["reconciliation_sha256"]
        return a

    def inputs(self):
        return dict(path=self.path,children=self.children,context=self.context,witnesses=self.witnesses,
                    witness_pin=self.pin,nonce=digest("aggregate-fresh"))

    def args(self):
        a=self.inputs()
        p=mod.prepare_aggregation(**a)
        self.assertTrue(p["aggregation_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def start(self):
        out=mod.record_aggregation(**self.args())
        self.assertTrue(out["aggregation_recorded"],out["reason"])
        self.assertFalse(out["global_distribution_complete"])
        self.assertFalse(out["authorization_granted"])
        return out

    def test_merkle_all_widths_and_tamper(self):
        for n in range(1,9):
            pins=sorted(digest(str(i)) for i in range(n))
            root=mod.merkle_root(pins)
            for i,pin in enumerate(pins):
                proof=mod.membership_proof(pins,i)
                self.assertTrue(mod.verify_membership(pin,proof,root))
                self.assertFalse(mod.verify_membership(digest("other"),proof,root))
                self.assertFalse(mod.verify_membership(pin,dict(proof,count=True),root))
                if proof["siblings"]:
                    bad=copy.deepcopy(proof)
                    bad["siblings"][0]=digest("tampered")
                    self.assertFalse(mod.verify_membership(pin,bad,root))

    def test_signed_aggregation_order_independent(self):
        out=self.start()
        self.assertEqual(out["covered_shards"],[1,1389])
        self.children.reverse()
        self.assertTrue(mod.audit_aggregation(**dict(self.inputs(),expected_aggregation_pin=out["aggregation_sha256"]))["aggregation_valid"])

    def test_duplicate_and_overlapping_shard(self):
        self.children.append(self.children[0])
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])
        self.children.pop()
        # A distinct valid child for the same shard still overlaps.
        self.children.append(self.child([self.f.views[0]],"rival"))
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])

    def test_child_pin_and_source_required(self):
        self.children[0]["pin"]="f"*64
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])
        Path(self.children[1]["path"]).unlink()
        self.children=self.children[1:]
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])

    def test_cross_child_replay(self):
        self.children.pop()
        v=self.f.views[1]
        self.f.captures[v["path"]][1].update(self.f.captures[self.f.views[0]["path"]][1])
        self.children.append(self.child([v],"replay"))
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])

    def test_role_overlap_and_nonce(self):
        self.assertFalse(mod.prepare_aggregation(**dict(self.inputs(),nonce=self.children[0]["nonce"]))["aggregation_prepared"])
        self.witnesses["organizations"][next(iter(self.private))]=next(iter(self.children[0]["witnesses"]["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.witnesses)
        self.assertFalse(mod.prepare_aggregation(**self.inputs())["aggregation_prepared"])

    def test_bad_quorum_and_alias(self):
        a=self.args()
        self.assertFalse(mod.record_aggregation(**dict(a,signatures={}))["aggregation_recorded"])
        self.assertFalse(mod.prepare_aggregation(**dict(self.inputs(),path=self.children[0]["path"]))["aggregation_prepared"])

    def test_fence_and_external_pin(self):
        out=self.start()
        self.assertFalse(mod.audit_aggregation(**dict(self.inputs(),expected_aggregation_pin="f"*64))["aggregation_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM federation_aggregation")
            conn.execute("DROP TRIGGER aggregation_no_update")
        self.assertFalse(mod.audit_aggregation(**dict(self.inputs(),expected_aggregation_pin=out["aggregation_sha256"]))["aggregation_valid"])


if __name__=="__main__":
    unittest.main()
