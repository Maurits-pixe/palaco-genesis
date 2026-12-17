"""v10.9 real signed divergent and prefix recovery ledgers, fixture vaults."""
import copy
import importlib.util
import shutil
import sqlite3
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("fork_v109","tools/constitutional_recovery_fork_checkpoint.py")
fixture=load("ledger_fixture_v108","tests/test_constitutional_recovery_ledger.py")


class ForkTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.root=self.f.f.f.root
        self.path=str(self.root/"fork.sqlite")
        self.private,self.witnesses=fixture.fixture.roster("fork-witness")
        self.pin=mod.succession._pin(self.witnesses)
        self.origin=self.f.head
        self.f.advance()
        self.left=self.view()
        # Copy a genuine verified ledger and preserve its first successor files.
        self.right=copy.deepcopy(self.left)
        self.right["path"]=str(self.root/"right.sqlite")
        shutil.copyfile(self.left["path"],self.right["path"])
        self.views=[self.left,self.right]

    def view(self):
        return dict(path=self.f.path,head=self.f.head,count=self.f.count,views=copy.deepcopy(self.f.views))

    def divergent(self):
        # Keep left generation three in distinct files, reset fixture to verified origin,
        # then create a competing generation with real signatures and different keys.
        for key in ("primary","replica"):
            old=Path(self.left["views"][0][key])
            new=old.with_name("left-"+old.name)
            old.rename(new)
            self.left["views"][0][key]=str(new)
        Path(self.right["path"]).unlink()
        self.f.path=self.right["path"]
        self.f.head,self.f.count,self.f.views=self.origin,0,[]
        self.f.f.views=copy.deepcopy(self.f.prior["views"])
        self.f.f.head=self.f.prior["expected_head"]
        self.f.cp,self.f.current=self.f.f.np,self.f.f.new
        self.f.advance()
        self.right=self.view()
        self.views=[self.left,self.right]

    def inputs(self):
        return dict(path=self.path,views=self.views,prior=self.f.prior,recovery=self.f.recovery,
                    recovery_pin=self.f.recovery_pin,policy_pin=self.f.policy_pin,witnesses=self.witnesses,
                    witness_pin=self.pin,nonce="9"*64)

    def args(self):
        a=self.inputs()
        p=mod.prepare_checkpoint(**a)
        self.assertTrue(p["checkpoint_prepared"],p["reason"])
        a["signatures"]=fixture.fixture.sign(self.private,mod.CLAIM_DOMAIN,p["claim"])
        return a

    def test_identical_history_not_fork(self):
        out=mod.record_checkpoint(**self.args())
        self.assertTrue(out["checkpoint_recorded"],out["reason"])
        self.assertEqual(out["relation"],"IDENTICAL")
        self.assertFalse(out["cross_branch_replay_detected"])
        self.assertFalse(out["authorization_granted"])

    def test_prefix_not_fork(self):
        self.f.path=self.right["path"]
        self.f.advance("REVIEWER_SUCCESSION")
        self.right=self.view()
        self.views=[self.left,self.right]
        out=mod.record_checkpoint(**self.args())
        self.assertTrue(out["checkpoint_recorded"],out["reason"])
        self.assertEqual(out["relation"],"PREFIX")
        self.assertEqual(out["common_prefix_count"],1)

    def test_real_fork_and_cross_branch_replay(self):
        self.divergent()
        out=mod.record_checkpoint(**self.args())
        self.assertTrue(out["checkpoint_recorded"],out["reason"])
        self.assertTrue(out["historical_fork_detected"])
        self.assertTrue(out["cross_branch_replay_detected"])
        self.assertFalse(out["global_consensus_proven"])
        self.assertTrue(out["conflict_quarantine_required"])
        self.views.reverse()
        self.assertTrue(mod.audit_checkpoint(**dict(self.inputs(),expected_checkpoint_pin=out["checkpoint_sha256"]))["checkpoint_valid"])

    def test_wrong_branch_pin_and_missing_source(self):
        self.right["head"]="f"*64
        self.assertFalse(mod.prepare_checkpoint(**self.inputs())["checkpoint_prepared"])
        self.right["head"]=self.left["head"]
        Path(self.right["path"]).unlink()
        self.assertFalse(mod.prepare_checkpoint(**self.inputs())["checkpoint_prepared"])

    def test_independent_witness_roles_and_nonce(self):
        self.assertFalse(mod.prepare_checkpoint(**dict(self.inputs(),nonce=self.f.prior["nonce"]))["checkpoint_prepared"])
        self.assertFalse(mod.prepare_checkpoint(**dict(self.inputs(),witnesses=self.f.recovery,
                         witness_pin=self.f.recovery_pin))["checkpoint_prepared"])

    def test_alias_denied(self):
        self.assertFalse(mod.prepare_checkpoint(**dict(self.inputs(),path=self.left["path"]))["checkpoint_prepared"])
        self.right["path"]=self.left["path"]
        self.assertFalse(mod.prepare_checkpoint(**self.inputs())["checkpoint_prepared"])

    def test_quorum_and_exact_seal(self):
        a=self.args()
        self.assertFalse(mod.record_checkpoint(**dict(a,signatures={}))["checkpoint_recorded"])
        out=mod.record_checkpoint(**a)
        self.assertTrue(out["checkpoint_recorded"])
        self.assertFalse(mod.audit_checkpoint(**dict(self.inputs(),expected_checkpoint_pin="f"*64))["checkpoint_valid"])

    def test_seal_fences_and_tamper(self):
        a=self.args()
        out=mod.record_checkpoint(**a)
        self.assertTrue(out["checkpoint_recorded"])
        self.assertFalse(mod.record_checkpoint(**a)["checkpoint_recorded"])
        with sqlite3.connect(self.path) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("DELETE FROM recovery_fork_checkpoint")
            c.execute("DROP TRIGGER fork_no_update")
        self.assertFalse(mod.audit_checkpoint(**dict(self.inputs(),expected_checkpoint_pin=out["checkpoint_sha256"]))["checkpoint_valid"])


if __name__=="__main__":
    unittest.main()
