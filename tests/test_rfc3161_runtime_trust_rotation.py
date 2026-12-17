"""v9.1 rotation witness history and independent oversight."""
import copy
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

mod=load("rotation_v91","tools/rfc3161_runtime_trust_rotation.py")
fixture=load("generation_fixture_v90","tests/test_rfc3161_runtime_generation_handoff.py")
digest=fixture.digest


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.GenerationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        pin=self.f.start()
        self.origin=dict(self.f.inputs(),expected_handoff_pin=pin)
        self.path=self.f.path+".rotation"
        self.head,self.count=mod.GENESIS,0
        self.old_private=self.f.private
        self.old_roster=self.f.roster
        self.oversight_private,self.oversight=self.f.f.f.f.f.f.f.f.f.roster("rotation-oversight")
        self.pin=mod.remote._digest(mod.OVERSIGHT_DOMAIN,self.oversight)
        self.fresh("rotation-next")

    def fresh(self,label):
        self.new_private,self.new=self.f.f.f.f.f.f.f.f.f.roster(label)
        self.new["revoked"]=sorted(set(self.old_roster["revoked"])|set(self.old_roster["keys"]))

    def inputs(self):
        return dict(path=self.path,head=self.head,count=self.count,origin=self.origin,
                    oversight=self.oversight,oversight_pin=self.pin)

    def request(self,nonce=None):
        return dict(self.inputs(),new_roster=self.new,nonce=digest("rotation-"+str(self.count)) if nonce is None else nonce)

    def args(self):
        a=self.request()
        out=mod.prepare_runtime_rotation(**a)
        self.assertTrue(out["runtime_rotation_prepared"],out["reason"])
        raw=mod.registry._canonical(out["claim"])
        for field,private in (("old_signatures",self.old_private),("new_signatures",self.new_private),
                              ("oversight_signatures",self.oversight_private)):
            a[field]={k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in private.items()}
        return a

    def advance(self):
        out=mod.record_runtime_rotation(**self.args())
        self.assertTrue(out["runtime_rotation_recorded"],out["reason"])
        self.assertFalse(out["rotated_witness_authority_activated"])
        self.assertFalse(out["authorization_granted"])
        self.head,self.count=out["rotation_head_sha256"],out["rotation_event_count"]
        self.old_roster,self.old_private=self.new,self.new_private
        return out

    def audit(self,**changes):
        return mod.audit_runtime_rotation(**dict(self.inputs(),**changes))

    def test_two_rotations_preserve_retired_keys_and_ids(self):
        first=self.advance()
        self.fresh("rotation-third")
        second=self.advance()
        self.assertTrue(set(first["retired_witness_keys"]).issubset(second["retired_witness_keys"]))
        self.assertEqual(len(second["retired_witness_ids"]),4)
        self.assertTrue(self.audit()["runtime_rotation_valid"])

    def test_retired_key_cannot_return_under_new_id(self):
        original=next(iter(self.old_roster["keys"].values()))
        self.advance()
        self.fresh("replacement")
        self.new["keys"][next(iter(self.new["keys"]))]=original
        self.assertFalse(mod.prepare_runtime_rotation(**self.request())["runtime_rotation_prepared"])

    def test_retirement_omission_denied(self):
        self.advance()
        self.fresh("replacement")
        self.new["revoked"].pop(0)
        self.assertFalse(mod.prepare_runtime_rotation(**self.request())["runtime_rotation_prepared"])

    def test_all_three_signatures_required(self):
        a=self.args()
        for field in ("old_signatures","new_signatures","oversight_signatures"):
            bad=copy.deepcopy(a)
            bad[field][next(iter(bad[field]))]="0"*128
            self.assertFalse(mod.record_runtime_rotation(**bad)["runtime_rotation_recorded"])

    def test_replay_and_stale_anchor_denied(self):
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_runtime_rotation(**a)["runtime_rotation_recorded"])
        self.fresh("replacement")
        self.assertFalse(mod.prepare_runtime_rotation(**self.request(digest("rotation-0")))["runtime_rotation_prepared"])
        self.assertFalse(self.audit(head="f"*64)["runtime_rotation_valid"])

    def test_role_overlap_and_handoff_nonce_denied(self):
        self.assertFalse(mod.prepare_runtime_rotation(**self.request(self.f.nonce))["runtime_rotation_prepared"])
        self.new["organizations"][next(iter(self.new["keys"]))]=next(iter(self.oversight["organizations"].values()))
        self.assertFalse(mod.prepare_runtime_rotation(**self.request())["runtime_rotation_prepared"])

    def test_origin_pin_and_alias_denied(self):
        a=self.request()
        a["origin"]=dict(self.origin,expected_handoff_pin="f"*64)
        self.assertFalse(mod.prepare_runtime_rotation(**a)["runtime_rotation_prepared"])
        self.assertFalse(mod.prepare_runtime_rotation(**dict(self.request(),path=self.f.path))["runtime_rotation_prepared"])

    def test_removed_fence_denies_audit(self):
        self.advance()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM runtime_trust_rotations")
            conn.execute("DROP TRIGGER trust_rotation_no_update")
        self.assertFalse(self.audit()["runtime_rotation_valid"])


if __name__=="__main__":
    unittest.main()
