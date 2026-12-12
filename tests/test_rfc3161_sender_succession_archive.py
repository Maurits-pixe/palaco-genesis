"""v8.2 independent archive and successor handoff."""
import copy
import hashlib
import importlib.util
import sqlite3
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

mod=load("succession_v82","tools/rfc3161_sender_succession_archive.py")
fixture=load("bilateral_fixture_v81","tests/test_rfc3161_bilateral_sender_finalization.py")

def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


class SuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.BilateralTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        out=self.f.start()
        self.path=self.f.path+".archive"
        self.a=self.f.args()
        self.a.pop("proofs")
        self.a.update(path=self.f.path,head=out["sender_head_sha256"],count=out["sender_event_count"],
                      closure_pin=out["finalization_sha256"])
        self.wp,self.writers=self.roster("next-writer")
        self.ap,self.archivists=self.roster("archivist")
        self.writer_pin=mod.remote._digest(mod.WRITER_DOMAIN,self.writers)
        self.archive_pin=mod.remote._digest(mod.ARCHIVE_DOMAIN,self.archivists)
        self.sid=digest("next-sender")
        self.policy=digest("next-policy")
        self.nonce=digest("archive-nonce")
        snap=mod.prepare_sender_archive(**self.a)
        self.assertTrue(snap["sender_archive_valid"],snap["reason"])
        self.snapshot=snap["snapshot"]

    def roster(self,prefix):
        private={prefix+"-"+x:Ed25519PrivateKey.generate() for x in ("a","b")}
        return private,{"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in private.items()},
                        "organizations":{k:k+"-org" for k in private},"revoked":[]}

    def args(self):
        a=dict(self.a)
        a["source_path"]=a.pop("path")
        claim=mod._claim(self.snapshot,a["head"],a["count"],a["closure_pin"],a["policy_pin"],
            a["authority_pin"],a["receiver_anchors"],self.writer_pin,self.archive_pin,self.sid,self.policy,self.nonce)
        raw=mod.registry._canonical(claim)
        def sign(keys):
            return {k:v.sign(mod.HANDOFF_DOMAIN+raw).hex() for k,v in keys.items()}
        return dict(a,path=self.path,writers=self.writers,writer_pin=self.writer_pin,
                    archivists=self.archivists,archive_pin=self.archive_pin,successor_id=self.sid,
                    successor_policy_pin=self.policy,nonce=self.nonce,
                    old_signatures=sign(self.f.f.f.private),writer_signatures=sign(self.wp),
                    archive_signatures=sign(self.ap))

    def record(self,**changes):
        return mod.record_sender_succession(**dict(self.args(),**changes))

    def start(self):
        out=self.record()
        self.assertTrue(out["sender_succession_recorded"],out["reason"])
        self.assertFalse(out["successor_writer_activated"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["external_archive_custody_proven"])
        return out["archive_sha256"]

    def audit(self,pin,**changes):
        a=self.args()
        for k in ("source_path","nonce","old_signatures","writer_signatures","archive_signatures"):
            a.pop(k)
        return mod.audit_sender_succession(**dict(a,expected_archive_pin=pin,**changes))

    def test_archive_replay_without_sender_file(self):
        pin=self.start()
        Path(self.f.path).unlink()
        out=self.audit(pin)
        self.assertTrue(out["sender_archive_valid"],out["reason"])

    def test_all_three_quorums_required(self):
        for field in ("old_signatures","writer_signatures","archive_signatures"):
            bad=self.args()
            bad[field][next(iter(bad[field]))]="0"*128
            self.assertFalse(mod.record_sender_succession(**bad)["sender_succession_recorded"])

    def test_historical_and_new_role_overlap_denied(self):
        self.writers["organizations"]["next-writer-a"]=next(iter(self.a["authority"]["organizations"].values()))
        self.writer_pin=mod.remote._digest(mod.WRITER_DOMAIN,self.writers)
        self.assertFalse(self.record()["sender_succession_recorded"])
        self.writers["organizations"]["next-writer-a"]="next-writer-a-org"
        self.writer_pin=mod.remote._digest(mod.WRITER_DOMAIN,self.writers)
        self.archivists["organizations"]["archivist-a"]="next-writer-a-org"
        self.archive_pin=mod.remote._digest(mod.ARCHIVE_DOMAIN,self.archivists)
        self.assertFalse(self.record()["sender_succession_recorded"])

    def test_replay_and_old_policy_denied(self):
        self.nonce=next(iter(self.f.proofs.values()))["nonce"]
        self.assertFalse(self.record()["sender_succession_recorded"])
        self.nonce=digest("fresh")
        self.policy=self.a["policy_pin"]
        self.assertFalse(self.record()["sender_succession_recorded"])

    def test_source_fence_required(self):
        with sqlite3.connect(self.f.path) as conn:
            conn.execute("DROP TRIGGER bilateral_sender_insert")
        self.assertFalse(self.record()["sender_succession_recorded"])

    def test_single_archive_and_source_alias_denied(self):
        self.assertFalse(self.record(path=self.f.path)["sender_succession_recorded"])
        pin=self.start()
        self.assertFalse(self.record()["sender_succession_recorded"])
        self.assertTrue(self.audit(pin)["sender_archive_valid"])

    def test_archive_tamper_and_external_pin_denied(self):
        pin=self.start()
        self.assertFalse(self.audit("f"*64)["sender_archive_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM sender_succession_archive")
            conn.execute("DROP TRIGGER succession_archive_update")
            conn.execute("UPDATE sender_succession_archive SET raw=x'00'")
        self.assertFalse(self.audit(pin)["sender_archive_valid"])

    def test_failed_install_rolls_back(self):
        with patch.object(mod,"_schema",side_effect=ValueError("synthetic install failure")):
            self.assertFalse(self.record()["sender_succession_recorded"])
        with sqlite3.connect(self.path) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='sender_succession_archive'").fetchone())
        self.start()


if __name__=="__main__":
    unittest.main()
