"""v9.2 current authority and historical review separation."""
import copy
import hashlib
import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("authority_lock_v92","tools/rfc3161_runtime_authority_lock.py")
fixture=load("rotation_fixture_v91","tests/test_rfc3161_runtime_trust_rotation.py")
def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()

def roster(prefix,revoked=()):
    private={prefix+"-"+x:Ed25519PrivateKey.generate() for x in ("a","b")}
    return private,{"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in private.items()},
                    "organizations":{k:k+"-org" for k in private},"revoked":sorted(revoked)}

def sign(private,claim):
    raw=mod.registry._canonical(claim)
    return {k:v.sign(mod.CLAIM_DOMAIN+raw).hex() for k,v in private.items()}


class AuthorityLockTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=str(Path(tmp.name)/"reviews.sqlite")
        self.old_private,old=roster("old")
        self.private,first=roster("current",old["keys"])
        self.next_private,second=roster("next",set(old["keys"])|set(first["keys"]))
        self.oversight_private,oversight=roster("oversight")
        self.source={"head":digest("rotation-one"),"count":1,
                     "origin":{"expected_handoff_pin":digest("handoff")},
                     "oversight":oversight,"oversight_pin":mod.remote._digest(mod.rotation.OVERSIGHT_DOMAIN,oversight)}
        self.history={1:(self.source["head"],first,sorted(old["keys"]),sorted(old["keys"].values()),
                         sorted(old["organizations"].values())),
                      2:(digest("rotation-two"),second,second["revoked"],
                         sorted(set(old["keys"].values())|set(first["keys"].values())),
                         sorted(set(old["organizations"].values())|set(first["organizations"].values())))}
        self.upstream={digest("used-upstream")}
        self.head,self.count=mod.GENESIS,0
        # Focused tests isolate the review ledger; the integration test uses real rotation replay.
        self.mock=patch.object(mod,"_capture",side_effect=lambda path,source:
            ({k:v for k,v in self.history.items() if k<=source["count"]},self.upstream))
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def inputs(self,subject="old-a",nonce=None):
        return dict(path=self.path,head=self.head,count=self.count,source=self.source,subject=subject,
                    nonce=digest("review-"+str(self.count)) if nonce is None else nonce)

    def args(self,subject="old-a"):
        a=self.inputs(subject)
        out=mod.prepare_authority_review(**a)
        self.assertTrue(out["authority_review_prepared"],out["reason"])
        a.update(current_signatures=sign(self.private,out["claim"]),
                 oversight_signatures=sign(self.oversight_private,out["claim"]))
        return a

    def advance(self,subject="old-a"):
        out=mod.record_authority_review(**self.args(subject))
        self.assertTrue(out["authority_review_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.head,self.count=out["review_head_sha256"],out["review_event_count"]
        return out

    def audit(self,**changes):
        return mod.audit_authority_lock(**dict(dict(path=self.path,head=self.head,count=self.count,source=self.source),**changes))

    def test_retired_current_unknown_all_denied(self):
        for sid,verdict in (("old-a","DENY_RETIRED"),("current-a","DENY_HOLD"),("unknown","DENY_UNKNOWN")):
            self.assertEqual(self.advance(sid)["verdict"],verdict)
        self.assertTrue(self.audit()["source_current"])

    def test_old_quorum_rejected_and_empty_genesis_recovered(self):
        a=self.args()
        c=mod.prepare_authority_review(**self.inputs())["claim"]
        self.assertFalse(mod.record_authority_review(**dict(a,current_signatures=sign(self.old_private,c)))["authority_review_recorded"])
        self.advance()

    def test_oversight_signature_required(self):
        a=self.args()
        self.assertFalse(mod.record_authority_review(**dict(a,oversight_signatures={}))["authority_review_recorded"])

    def test_historical_review_after_rotation_and_old_quorum_denial(self):
        self.advance()
        self.source.update(head=self.history[2][0],count=2)
        self.assertFalse(self.audit()["source_current"])
        stale=self.args()
        self.assertFalse(mod.record_authority_review(**stale)["authority_review_recorded"])
        self.private=self.next_private
        self.assertEqual(self.advance("current-a")["verdict"],"DENY_RETIRED")
        self.assertTrue(self.audit()["source_current"])

    def test_rollback_and_cross_role_replay(self):
        self.advance()
        self.assertFalse(mod.prepare_authority_review(**self.inputs(nonce=digest("review-0")))["authority_review_prepared"])
        self.assertFalse(mod.prepare_authority_review(**self.inputs(nonce=digest("used-upstream")))["authority_review_prepared"])
        self.source.update(head=self.history[2][0],count=2)
        self.private=self.next_private
        self.advance()
        self.source.update(head=self.history[1][0],count=1)
        self.assertFalse(self.audit()["authority_lock_valid"])

    def test_fences_and_terminal_pin(self):
        self.advance()
        self.assertFalse(self.audit(head="f"*64)["authority_lock_valid"])
        with sqlite3.connect(self.path) as conn:
            for sql in ("INSERT INTO authority_activation VALUES ('x')","DELETE FROM authority_reviews"):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(sql)
            conn.execute("DROP TRIGGER authority_activation_no_insert")
        self.assertFalse(self.audit()["authority_lock_valid"])

    def test_unrelated_database_denied(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("CREATE TABLE unrelated(x)")
        self.assertFalse(mod.prepare_authority_review(**self.inputs())["authority_review_prepared"])


class IntegrationTests(unittest.TestCase):
    def test_real_rotation_replay_and_lock(self):
        f=fixture.RotationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.advance()
        source=f.inputs()
        path=f.path+".lock"
        a=dict(path=path,head=mod.GENESIS,count=0,source=source,
               subject=next(iter(f.origin["witnesses"]["keys"])),nonce=digest("actual-review"))
        out=mod.prepare_authority_review(**a)
        self.assertTrue(out["authority_review_prepared"],out["reason"])
        c=out["claim"]
        out=mod.record_authority_review(**a,current_signatures=sign(f.old_private,c),
                                      oversight_signatures=sign(f.oversight_private,c))
        self.assertTrue(out["authority_review_recorded"],out["reason"])
        self.assertEqual(out["verdict"],"DENY_RETIRED")
        self.assertTrue(mod.audit_authority_lock(path,out["review_head_sha256"],1,source)["authority_lock_valid"])
        bad=dict(source,head="f"*64)
        self.assertFalse(mod.audit_authority_lock(path,out["review_head_sha256"],1,bad)["authority_lock_valid"])


if __name__=="__main__":
    unittest.main()
