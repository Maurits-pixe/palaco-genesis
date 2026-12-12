"""v8.3 independently signed successor selection and competing evidence."""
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

mod=load("registry_v83","tools/rfc3161_unique_sender_successor_registry.py")
fixture=load("archive_fixture_v82","tests/test_rfc3161_sender_succession_archive.py")


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.archive_pin=self.f.start()
        self.first=self.f.path
        self.path=self.first+".registry"
        self.origin={k:self.f.a[k] for k in mod.FIELDS}
        self.private,self.roster=self.f.roster("registrar")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.nonce=fixture.digest("registry-first")

    def args(self,head=mod.GENESIS,count=0,nonce=None):
        nonce=self.nonce if nonce is None else nonce
        out=mod.prepare_successor_proposal(self.f.path,self.archive_pin,self.origin,
                                           self.f.writers,self.f.archivists)
        self.assertTrue(out["successor_review_valid"],out["reason"])
        claim=mod._claim(out["proposal"],head,count,self.pin,nonce)
        return dict(path=self.path,head=head,count=count,origin=self.origin,registrars=self.roster,
                    registrar_pin=self.pin,archive_path=self.f.path,archive_pin=self.archive_pin,
                    writers=self.f.writers,archivists=self.f.archivists,nonce=nonce,
                    signatures={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(claim)).hex()
                                for k,v in self.private.items()})

    def record(self,**changes):
        return mod.register_successor(**dict(self.args(),**changes))

    def start(self):
        out=self.record()
        self.assertTrue(out["successor_selection_recorded"],out["reason"])
        self.assertFalse(out["successor_writer_activated"])
        self.assertFalse(out["global_successor_uniqueness_proven"])
        return out["registry_head_sha256"]

    def rival(self,change=True):
        self.f.path=self.first+".rival"
        if change:
            self.f.sid=fixture.digest("rival-sender")
        self.f.nonce=fixture.digest("rival-archive")
        self.archive_pin=self.f.start()

    def audit(self,head,count):
        return mod.audit_successor_registry(self.path,head,count,self.origin,self.roster,self.pin)

    def test_conflict_retained_and_freeze(self):
        head=self.start()
        self.rival()
        a=self.args(head,1,fixture.digest("registry-second"))
        out=mod.register_successor(**a)
        self.assertTrue(out["competing_successor_recorded"],out["reason"])
        self.assertTrue(out["successor_registry_frozen"])
        head=out["registry_head_sha256"]
        self.assertTrue(self.audit(head,2)["successor_registry_frozen"])
        self.assertFalse(mod.register_successor(**self.args(head,2,fixture.digest("third")))["successor_selection_recorded"])

    def test_duplicate_identity_not_conflict(self):
        head=self.start()
        self.rival(False)
        self.assertFalse(mod.register_successor(**self.args(head,1,fixture.digest("second")))["competing_successor_recorded"])
        self.assertTrue(self.audit(head,1)["successor_registry_valid"])

    def test_replay_and_stale_anchor_denied(self):
        head=self.start()
        self.rival()
        self.assertFalse(mod.register_successor(**self.args(head,1))["competing_successor_recorded"])
        self.assertFalse(self.record()["successor_selection_recorded"])

    def test_archive_nonce_and_role_overlap_denied(self):
        self.assertFalse(mod.register_successor(**self.args(nonce=self.f.nonce))["successor_selection_recorded"])
        self.roster["organizations"]["registrar-a"]=self.f.writers["organizations"]["next-writer-a"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.record()["successor_selection_recorded"])

    def test_bad_signature_and_archive_pin_denied(self):
        self.assertFalse(self.record(registrar_pin="f"*64)["successor_selection_recorded"])
        self.assertFalse(self.record(archive_pin="f"*64)["successor_selection_recorded"])
        self.assertFalse(self.record(signatures={"registrar-a":"0"*128,"registrar-b":"0"*128})["successor_selection_recorded"])

    def test_audit_without_original_archives(self):
        head=self.start()
        self.rival()
        out=mod.register_successor(**self.args(head,1,fixture.digest("second")))
        self.assertTrue(out["competing_successor_recorded"],out["reason"])
        Path(self.first).unlink()
        Path(self.f.path).unlink()
        self.assertTrue(self.audit(out["registry_head_sha256"],2)["successor_registry_frozen"])

    def test_alias_denied_and_tamper(self):
        self.assertFalse(self.record(path=self.first)["successor_selection_recorded"])
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM successor_registry")
            conn.execute("DROP TRIGGER successor_registry_no_update")
            conn.execute("UPDATE successor_registry SET raw=x'00'")
        self.assertFalse(self.audit(head,1)["successor_registry_valid"])

    def test_external_terminal_pin_required(self):
        head=self.start()
        self.assertFalse(self.audit("f"*64,1)["successor_registry_valid"])
        self.assertFalse(self.audit(head,2)["successor_registry_valid"])


if __name__=="__main__":
    unittest.main()
