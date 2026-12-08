"""v7.5 dual SQLite transaction and independent custody regressions."""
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

mod=load("quarantine_v75","tools/rfc3161_cross_register_quarantine_enforcement.py")
fixture=load("conflict_fixture_v74","tests/test_rfc3161_cross_register_handoff_conflicts.py")


class DualQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.CrossRegisterTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.conflict_pin=self.f.start()
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("custody-a","custody-b")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.left,self.right=self.f.left["path"],self.f.right["path"]

    def args(self,nonce=None):
        nonce=hashlib.sha256(b"custody-v75").hexdigest() if nonce is None else nonce
        event=mod._read_conflict(self.f.path,self.conflict_pin)
        claim=mod._claim(event,self.conflict_pin,self.pin,nonce)
        sig={sid:k.sign(mod.DOMAIN+mod.registry._canonical(claim)).hex() for sid,k in self.private.items()}
        return dict(left=self.left,right=self.right,conflict_path=self.f.path,
            expected_conflict_pin=self.conflict_pin,publication_inputs=self.f.f.a,
            anchor_roster=self.f.f.ar,anchor_pin=self.f.f.pin,reviewers=self.f.reviewers,
            review_pin=self.f.pin,custodians=self.roster,custodian_pin=self.pin,nonce=nonce,signatures=sig)

    def enforce(self,**changes):
        return mod.enforce_dual_register_quarantine(**dict(self.args(),**changes))

    def audit(self,pin):
        args=self.args()
        for k in ("conflict_path","nonce","signatures"):
            args.pop(k)
        return mod.audit_dual_register_quarantine(**args,expected_seal_pin=pin)

    def start(self):
        out=self.enforce()
        self.assertTrue(out["dual_register_quarantine_valid"],out["reason"])
        self.assertFalse(out["external_conflict_custody_proven"])
        self.assertFalse(out["authorization_granted"])
        return out["custody_seal_sha256"]

    def test_both_fences_and_audit(self):
        pin=self.start()
        for path in (self.left,self.right):
            with sqlite3.connect(path) as conn:
                for sql in ("INSERT INTO publication_handoffs VALUES (2,'x',x'00','y')",
                            "UPDATE publication_handoffs SET raw=x'00'",
                            "DELETE FROM publication_handoffs",
                            "DELETE FROM quarantine_custody",
                            "INSERT OR REPLACE INTO quarantine_custody VALUES (1,x'00','z')"):
                    with self.assertRaises(sqlite3.IntegrityError):
                        conn.execute(sql)
        self.assertTrue(self.audit(pin)["dual_register_quarantine_valid"])

    def test_legacy_valid_writer_blocked(self):
        self.start()
        f=self.f.f
        f.path=self.left
        new=self.f.new
        final=f.successor(new,"publication-q","publication-y")
        e=f.event(new,final,self.f.left["head"],1)
        self.assertFalse(f.record(e,new,self.f.left["head"],1)["publication_witness_handoff_recorded"])

    def test_second_install_failure_rolls_back_both(self):
        original=mod._install
        def fail(conn,schema,raw,digest):
            if schema=="rival":
                raise sqlite3.OperationalError("synthetic second install failure")
            original(conn,schema,raw,digest)
        with patch.object(mod,"_install",side_effect=fail):
            self.assertFalse(self.enforce()["dual_register_quarantine_valid"])
        for path in (self.left,self.right):
            with sqlite3.connect(path) as conn:
                self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='quarantine_custody'").fetchone())
        self.start()

    def test_wrong_pins_and_forged_custody_denied(self):
        for changes in ({"expected_conflict_pin":"f"*64},{"custodian_pin":"f"*64},
                        {"signatures":{"custody-a":"0"*128,"custody-b":"0"*128}}):
            self.assertFalse(self.enforce(**changes)["dual_register_quarantine_valid"])

    def test_role_overlap_and_prior_nonce_denied(self):
        self.assertFalse(mod.enforce_dual_register_quarantine(**self.args(fixture.nonce("conflict-review")))[
            "dual_register_quarantine_valid"])
        self.roster["organizations"]["custody-a"]=self.f.reviewers["organizations"]["conflict-a"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.enforce()["dual_register_quarantine_valid"])

    def test_wal_rejected_without_install(self):
        with sqlite3.connect(self.right) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0],"wal")
        self.assertFalse(self.enforce()["dual_register_quarantine_valid"])
        with sqlite3.connect(self.left) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='quarantine_custody'").fetchone())

    def test_live_view_changed_denied(self):
        with sqlite3.connect(self.right) as conn:
            conn.execute("DROP TRIGGER publication_handoffs_no_update")
            conn.execute("UPDATE publication_handoffs SET raw=x'00'")
        self.assertFalse(self.enforce()["dual_register_quarantine_valid"])

    def test_seal_audit_without_conflict_file_and_tamper(self):
        args=self.args()
        pin=self.start()
        Path(self.f.path).unlink()
        for k in ("conflict_path","nonce","signatures"):
            args.pop(k)
        self.assertTrue(mod.audit_dual_register_quarantine(**args,expected_seal_pin=pin)[
            "dual_register_quarantine_valid"])
        with sqlite3.connect(self.right) as conn:
            conn.execute("DROP TRIGGER quarantine_handoff_insert")
        self.assertFalse(mod.audit_dual_register_quarantine(**args,expected_seal_pin=pin)[
            "dual_register_quarantine_valid"])


if __name__=="__main__":
    unittest.main()
