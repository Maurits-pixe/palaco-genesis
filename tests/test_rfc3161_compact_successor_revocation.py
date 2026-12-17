"""v8.6 compact revocation history and mandatory source replay."""
import copy
import importlib.util
import shutil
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

mod=load("revocation_v86","tools/rfc3161_compact_successor_revocation.py")
fixture=load("continuity_fixture_v85","tests/test_rfc3161_successor_checkpoint_continuity.py")
digest=fixture.digest


class RevocationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ContinuityTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.advance()
        self.path=self.f.path+".revocations"
        self.head,self.count=mod.GENESIS,0
        self.private,self.roster=self.f.f.f.f.roster("revocation")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)

    def audit_args(self):
        return dict(path=self.path,head=self.head,count=self.count,source=self.f.audit_args(),
                    witnesses=self.roster,witness_pin=self.pin)

    def freeze(self):
        self.f.f.rival()
        self.f.new_checkpoint("conflict")
        out=self.f.advance()
        self.assertTrue(out["successor_registry_frozen"])

    def args(self):
        a=dict(self.audit_args(),nonce=digest("revocation-"+str(self.count)))
        out=mod.prepare_compact_revocation(**a)
        self.assertTrue(out["revocation_claim_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def advance(self):
        out=mod.record_compact_revocation(**self.args())
        self.assertTrue(out["compact_revocation_recorded"],out["reason"])
        self.assertFalse(out["operational_revocation_enforced"])
        self.assertFalse(out["authorization_granted"])
        self.assertLess(out["compact_event_bytes"],mod.MAX_BYTES)
        self.head,self.count=out["revocation_head_sha256"],out["revocation_event_count"]
        return out

    def audit(self,**changes):
        return mod.audit_compact_revocations(**dict(self.audit_args(),**changes))

    def test_consistent_source_cannot_issue_revocation(self):
        out=mod.prepare_compact_revocation(**self.audit_args(),nonce=digest("fresh"))
        self.assertFalse(out["revocation_claim_prepared"])

    def test_frozen_source_and_compact_record(self):
        self.freeze()
        out=self.advance()
        self.assertEqual(len(out["blocked_successor_ids"]),2)
        self.assertTrue(self.audit()["source_current"])
        with sqlite3.connect(self.path) as conn:
            event=mod.json.loads(conn.execute("SELECT raw FROM successor_revocations").fetchone()[0])
        self.assertEqual(set(event),{"claim","signatures"})

    def test_sticky_revocation_after_consistent_source(self):
        self.freeze()
        first=self.advance()
        c=self.f.f
        shutil.copyfile(c.left["path"],c.right["path"])
        c.right.update(head=c.left["head"],count=c.left["count"])
        self.f.new_checkpoint("consistent")
        self.f.advance()
        self.assertFalse(self.audit()["source_current"])
        out=self.advance()
        self.assertEqual(out["blocked_successor_ids"],first["blocked_successor_ids"])
        self.assertTrue(self.audit()["source_current"])

    def test_duplicate_and_stale_anchor_denied(self):
        self.freeze()
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_compact_revocation(**a)["compact_revocation_recorded"])
        self.assertFalse(mod.prepare_compact_revocation(**self.audit_args(),
                         nonce=digest("fresh"))["revocation_claim_prepared"])
        self.assertFalse(self.audit(head="f"*64)["revocation_registry_valid"])

    def test_bad_signature_and_role_overlap(self):
        self.freeze()
        a=self.args()
        self.assertFalse(mod.record_compact_revocation(**dict(a,signatures={k:"0"*128 for k in self.private}))[
            "compact_revocation_recorded"])
        a["witnesses"]=copy.deepcopy(self.roster)
        a["witnesses"]["organizations"][next(iter(self.private))]=next(iter(self.f.roster["organizations"].values()))
        a["witness_pin"]=mod.remote._digest(mod.ROSTER_DOMAIN,a["witnesses"])
        self.assertFalse(mod.record_compact_revocation(**a)["compact_revocation_recorded"])

    def test_source_required_and_alias_denied(self):
        self.freeze()
        a=self.args()
        self.assertFalse(mod.record_compact_revocation(**dict(a,path=self.f.path))["compact_revocation_recorded"])
        self.advance()
        Path(self.f.path).unlink()
        self.assertFalse(self.audit()["revocation_registry_valid"])

    def test_consumed_propagation_nonce_denied(self):
        self.freeze()
        self.assertFalse(mod.prepare_compact_revocation(**self.audit_args(),
                         nonce=digest("propagate-1"))["revocation_claim_prepared"])

    def test_tampered_fence_denied(self):
        self.freeze()
        self.advance()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM successor_revocations")
            conn.execute("DROP TRIGGER revocation_no_update")
        self.assertFalse(self.audit()["revocation_registry_valid"])


if __name__=="__main__":
    unittest.main()
