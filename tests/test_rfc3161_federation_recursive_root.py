"""v9.9 signed recursive nodes with real lower seals and controlled upstream captures."""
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

mod=load("recursive_v99","tools/rfc3161_federation_recursive_root.py")
fixture=load("aggregate_fixture_v98","tests/test_rfc3161_federation_merkle_aggregation.py")
digest,roster=fixture.digest,fixture.roster


class RecursiveTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AggregationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.context=self.f.context
        self.path=str(self.f.f.root/"universal")
        self.private,self.witnesses=roster("universal")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.witnesses)
        for p in (patch.object(mod.receipt,"_separate"),
                  patch.object(mod.shards,"_capture",side_effect=lambda v,c:copy.deepcopy(self.f.f.captures[v["path"]]))):
            p.start()
            self.addCleanup(p.stop)
        self.children=[self.node([c],"aggregate-"+str(i),False) for i,c in enumerate(self.f.children)]

    def node(self,children,label,recursive):
        private,witnesses=roster(label)
        domain=mod.ROSTER_DOMAIN if recursive else mod.aggregate.ROSTER_DOMAIN
        a=dict(path=str(self.f.f.root/label),children=children,context=self.context,
               witnesses=witnesses,witness_pin=mod.remote._digest(domain,witnesses),nonce=digest(label))
        prep=mod.prepare_recursive_root if recursive else mod.aggregate.prepare_aggregation
        record=mod.record_recursive_root if recursive else mod.aggregate.record_aggregation
        p=prep(**a)
        self.assertTrue(p["recursive_root_prepared" if recursive else "aggregation_prepared"],p["reason"])
        domain=mod.CLAIM_DOMAIN if recursive else mod.aggregate.CLAIM_DOMAIN
        out=record(**a,signatures={k:v.sign(domain+mod.registry._canonical(p["claim"])).hex() for k,v in private.items()})
        self.assertTrue(out["recursive_root_recorded" if recursive else "aggregation_recorded"],out["reason"])
        a.pop("context")
        a.update(kind="recursive" if recursive else "aggregate",pin=out["root_sha256" if recursive else "aggregation_sha256"])
        return a

    def inputs(self):
        return dict(path=self.path,children=self.children,context=self.context,witnesses=self.witnesses,
                    witness_pin=self.pin,nonce=digest("universal-fresh"))

    def args(self):
        a=self.inputs()
        p=mod.prepare_recursive_root(**a)
        self.assertTrue(p["recursive_root_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def start(self):
        out=mod.record_recursive_root(**self.args())
        self.assertTrue(out["recursive_root_recorded"],out["reason"])
        self.assertFalse(out["global_distribution_complete"])
        self.assertFalse(out["authorization_granted"])
        return out

    def test_real_recursive_child_and_order(self):
        self.children=[self.node([self.children[0]],"recursive-one",True),self.children[1]]
        out=self.start()
        self.assertEqual(out["covered_shards"],[1,1389])
        self.assertFalse(out["namespace_coverage_complete"])
        self.children.reverse()
        self.assertTrue(mod.audit_recursive_root(**dict(self.inputs(),expected_root_pin=out["root_sha256"]))["recursive_root_valid"])

    def test_duplicate_node_and_path_denied(self):
        self.children.append(self.children[0])
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])
        self.children.pop()
        self.children[1]["path"]=self.children[0]["path"]
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])

    def test_node_pin_and_missing_source(self):
        old=self.children[0]["pin"]
        self.children[0]["pin"]="f"*64
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])
        self.children[0]["pin"]=old
        Path(self.children[0]["path"]).unlink()
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])

    def test_depth_limit(self):
        self.children=[self.node([self.children[0]],"depth-one",True)]
        self.children=[self.node(self.children,"depth-two",True)]
        self.children=[self.node(self.children,"depth-three",True)]
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])

    def test_nonce_and_role_overlap(self):
        self.assertFalse(mod.prepare_recursive_root(**dict(self.inputs(),nonce=self.children[0]["nonce"]))["recursive_root_prepared"])
        self.witnesses["organizations"][next(iter(self.private))]=next(iter(self.children[0]["witnesses"]["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.witnesses)
        self.assertFalse(mod.prepare_recursive_root(**self.inputs())["recursive_root_prepared"])

    def test_full_namespace_arithmetic_with_controlled_capture(self):
        # Isolate coverage predicate; this is not a full-scale cryptographic load test.
        all_addresses=mod._namespace()
        self.assertEqual(len(all_addresses),22220)
        a=set(sorted(all_addresses)[:11110])
        b=all_addresses-a
        ctx={"used":set(),"upstream":set(),"common":(set(),set(),set()),"local":(set(),set(),set())}
        def result(addresses,parts,missing=()):
            return ({"covered_shards":parts,"registered_addresses":sorted(addresses),
                     "missing_addresses":list(missing),"merkle_root_sha256":digest(str(len(parts)))},copy.deepcopy(ctx))
        first=result(a,list(range(1,695)))
        second=result(b,list(range(695,1390)))
        with patch.object(mod,"_capture",side_effect=[first,second]):
            p=mod.prepare_recursive_root(**self.inputs())
        self.assertTrue(p["claim"]["full_namespace_receipts_verified"])
        missing=next(iter(b))
        with patch.object(mod,"_capture",side_effect=[first,result(b-{missing},list(range(695,1390)),[missing])]):
            p=mod.prepare_recursive_root(**self.inputs())
        self.assertTrue(p["claim"]["namespace_coverage_complete"])
        self.assertFalse(p["claim"]["full_namespace_receipts_verified"])

    def test_invalid_quorum_and_output_alias(self):
        a=self.args()
        self.assertFalse(mod.record_recursive_root(**dict(a,signatures={}))["recursive_root_recorded"])
        self.assertFalse(mod.prepare_recursive_root(**dict(self.inputs(),path=self.children[0]["path"]))["recursive_root_prepared"])

    def test_seal_and_fence_tampering(self):
        out=self.start()
        self.assertFalse(mod.audit_recursive_root(**dict(self.inputs(),expected_root_pin="f"*64))["recursive_root_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM recursive_evidence_root")
            conn.execute("DROP TRIGGER recursive_root_no_update")
        self.assertFalse(mod.audit_recursive_root(**dict(self.inputs(),expected_root_pin=out["root_sha256"]))["recursive_root_valid"])


if __name__=="__main__":
    unittest.main()
