"""v8.7 denial-only admission review and managed activation fences."""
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

mod=load("gate_v87","tools/rfc3161_successor_revocation_gate.py")
fixture=load("revocation_fixture_v86","tests/test_rfc3161_compact_successor_revocation.py")
digest=fixture.digest


class GateTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RevocationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.freeze()
        out=self.f.advance()
        self.sid=out["blocked_successor_ids"][0]
        self.path=self.f.path+".gate"
        self.head,self.count=mod.GENESIS,0
        self.private,self.roster=self.f.f.f.f.f.roster("admission-review")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)

    def audit_args(self):
        return dict(path=self.path,head=self.head,count=self.count,revocation_path=self.f.path,
            revocation_head=self.f.head,revocation_count=self.f.count,source=self.f.f.audit_args(),
            witnesses=self.f.roster,witness_pin=self.f.pin,reviewers=self.roster,reviewer_pin=self.pin)

    def args(self,sid=None,nonce=None):
        a=dict(self.audit_args(),successor_id=self.sid if sid is None else sid,
               nonce=digest("admission-"+str(self.count)) if nonce is None else nonce)
        out=mod.prepare_admission_denial(**a)
        self.assertTrue(out["denial_claim_prepared"],out["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(out["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def advance(self,sid=None):
        out=mod.record_admission_denial(**self.args(sid))
        self.assertTrue(out["admission_denial_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["admission_granted"])
        self.assertFalse(out["successor_writer_activated"])
        self.head,self.count=out["review_head_sha256"],out["review_event_count"]
        return out

    def audit(self,**changes):
        return mod.audit_admission_denials(**dict(self.audit_args(),**changes))

    def test_revoked_and_unknown_both_denied(self):
        self.assertEqual(self.advance()["verdict"],"DENY_REVOKED")
        self.assertEqual(self.advance(digest("unknown-successor"))["verdict"],"DENY_QUARANTINE")
        self.assertTrue(self.audit()["source_current"])

    def test_activation_table_and_review_fences(self):
        self.advance()
        with sqlite3.connect(self.path) as conn:
            for sql in ("INSERT INTO successor_activation VALUES ('x')",
                        "UPDATE successor_admission_reviews SET raw=x'00'",
                        "DELETE FROM successor_admission_reviews"):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(sql)
        self.assertTrue(self.audit()["managed_activation_fenced"])

    def test_nonce_and_anchor_replay(self):
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_admission_denial(**a)["admission_denial_recorded"])
        self.assertFalse(mod.prepare_admission_denial(**self.audit_args(),successor_id=self.sid,
            nonce=digest("admission-0"))["denial_claim_prepared"])
        self.assertFalse(self.audit(head="f"*64)["admission_review_valid"])

    def test_stale_revocation_requires_refresh(self):
        self.advance()
        self.f.f.new_checkpoint("next")
        self.f.f.advance()
        self.assertFalse(self.audit()["source_current"])
        self.assertFalse(mod.prepare_admission_denial(**self.audit_args(),successor_id=self.sid,
            nonce=digest("fresh"))["denial_claim_prepared"])
        self.f.advance()
        self.assertEqual(self.advance()["verdict"],"DENY_REVOKED")
        self.assertTrue(self.audit()["source_current"])

    def test_missing_source_and_wrong_revocation_anchor(self):
        self.advance()
        self.assertFalse(self.audit(revocation_head="f"*64)["admission_review_valid"])
        Path(self.f.f.path).unlink()
        out=self.audit()
        self.assertFalse(out["admission_review_valid"])
        self.assertFalse(out["admission_granted"])

    def test_signature_and_role_overlap(self):
        a=self.args()
        self.assertFalse(mod.record_admission_denial(**dict(a,signatures={k:"0"*128 for k in self.private}))[
            "admission_denial_recorded"])
        self.roster["organizations"][next(iter(self.private))]=next(iter(self.f.roster["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_admission_denial(**self.audit_args(),successor_id=self.sid,
            nonce=digest("fresh"))["denial_claim_prepared"])

    def test_alias_and_unmanaged_database_denied(self):
        a=self.args()
        self.assertFalse(mod.record_admission_denial(**dict(a,path=self.f.path))["admission_denial_recorded"])
        with sqlite3.connect(self.path) as conn:
            conn.execute("CREATE TABLE unrelated(x)")
        self.assertFalse(mod.record_admission_denial(**a)["admission_denial_recorded"])

    def test_removed_activation_fence_denied(self):
        self.advance()
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER activation_no_insert")
        out=self.audit()
        self.assertFalse(out["admission_review_valid"])
        self.assertFalse(out["admission_granted"])


if __name__=="__main__":
    unittest.main()
