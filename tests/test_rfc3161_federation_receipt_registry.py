"""v9.6 local registry: real receipt and registration signatures, controlled upstream views."""
import copy
import hashlib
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

mod=load("registry_v96","tools/rfc3161_federation_receipt_registry.py")
fixture=load("receipt_fixture_v95","tests/test_rfc3161_federation_evidence_receipt.py")
digest,roster=fixture.digest,fixture.roster


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReceiptTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.path+".registry"
        self.head,self.count=mod.GENESIS,0
        self.private,self.registrars=roster("receipt-registrar")
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.registrars)
        self.second_private,second=roster("second-recipient")
        self.directory={"4444:5":{"recipient":self.f.recipient,"roster":self.f.receivers},
                        "1:1":{"recipient":{"mundo":1,"citadel":1},"roster":second}}
        self.directory_pin=mod.remote._digest(mod.DIRECTORY_DOMAIN,self.directory)
        self.context={k:v for k,v in self.f.inputs().items() if k in mod.FIELDS}
        p=patch.object(mod.receipt.continuity.federation,"_separate")
        p.start()
        self.addCleanup(p.stop)
        p=patch.object(mod.receipt.continuity.federation,"_capture",
                       side_effect=lambda v:copy.deepcopy(self.f.f.views[v["path"]]))
        p.start()
        self.addCleanup(p.stop)
        self.source=self.f.path
        self.receipt_pin=self.f.start()[0]

    def inputs(self):
        return dict(path=self.path,head=self.head,count=self.count,context=self.context,
                    directory=self.directory,directory_pin=self.directory_pin,
                    registrars=self.registrars,registrar_pin=self.pin)

    def request(self,nonce=None):
        return dict(self.inputs(),source_path=self.source,receipt_pin=self.receipt_pin,
                    nonce=digest("register-"+str(self.count)) if nonce is None else nonce)

    def args(self):
        a=self.request()
        p=mod.prepare_registration(**a)
        self.assertTrue(p["registration_claim_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex()
                         for k,v in self.private.items()}
        return a

    def advance(self):
        out=mod.record_registration(**self.args())
        self.assertTrue(out["receipt_registration_recorded"],out["reason"])
        self.assertFalse(out["global_receipt_uniqueness_proven"])
        self.assertFalse(out["authorization_granted"])
        self.head,self.count=out["registry_head_sha256"],out["registry_event_count"]
        return out

    def second(self,recipient="1:1",distribution_nonce="distribution-two",receipt_nonce="receipt-two"):
        self.source=self.f.path+".next"
        entry=self.directory[recipient]
        receivers=entry["roster"]
        private=self.second_private if recipient=="1:1" else self.f.rp
        a=self.f.inputs()
        a.update(path=self.f.f.path,recipient=entry["recipient"],receivers=receivers,
                 receiver_pin=mod.remote._digest(mod.receipt.RECEIVER_DOMAIN,receivers),nonce=digest(distribution_nonce))
        p=mod.receipt.prepare_distribution(**a)
        self.assertTrue(p["distribution_claim_prepared"],p["reason"])
        package={"snapshot":p["snapshot"],"claim":p["claim"],"signatures":{
            k:v.sign(mod.receipt.CLAIM_DOMAIN+mod.registry._canonical(p["claim"])).hex() for k,v in self.f.sp.items()}}
        package_pin=hashlib.sha256(mod.receipt.PACKAGE_DOMAIN+mod.registry._canonical(package)).hexdigest()
        a.update(path=self.source,nonce=digest(receipt_nonce),package=package,expected_package_pin=package_pin)
        p=mod.receipt.prepare_receipt(**a)
        self.assertTrue(p["receipt_claim_prepared"],p["reason"])
        out=mod.receipt.record_receipt(**a,signatures={
            k:v.sign(mod.receipt.RECEIPT_DOMAIN+mod.registry._canonical(p["claim"])).hex() for k,v in private.items()})
        self.assertTrue(out["federation_receipt_recorded"],out["reason"])
        self.receipt_pin=out["receipt_sha256"]

    def audit(self,**changes):
        return mod.audit_receipt_registry(**dict(self.inputs(),**changes))

    def test_two_recipients_and_embedded_receipt_replay(self):
        first=self.source
        self.advance()
        self.second()
        out=self.advance()
        self.assertEqual(out["registered_addresses"],["1:1","4444:5"])
        Path(first).unlink()
        Path(self.source).unlink()
        self.assertTrue(self.audit()["receipt_registry_valid"])

    def test_same_recipient_new_receipt_denied(self):
        self.advance()
        self.second("4444:5")
        self.assertFalse(mod.prepare_registration(**self.request())["registration_claim_prepared"])

    def test_cross_recipient_nonce_replay_denied(self):
        self.advance()
        self.second(distribution_nonce="register-0")
        self.assertFalse(mod.prepare_registration(**self.request())["registration_claim_prepared"])

    def test_bad_signature_and_genesis_retry(self):
        a=self.args()
        self.assertFalse(mod.record_registration(**dict(a,signatures={}))["receipt_registration_recorded"])
        self.assertTrue(self.advance()["receipt_registry_valid"])

    def test_stale_anchor_duplicate_and_directory_pin(self):
        a=self.args()
        self.advance()
        self.assertFalse(mod.record_registration(**a)["receipt_registration_recorded"])
        self.assertFalse(mod.prepare_registration(**self.request())["registration_claim_prepared"])
        self.assertFalse(self.audit(directory_pin="f"*64)["receipt_registry_valid"])

    def test_alias_pin_and_independent_roles(self):
        a=self.request()
        self.assertFalse(mod.prepare_registration(**dict(a,path=self.source))["registration_claim_prepared"])
        self.assertFalse(mod.prepare_registration(**dict(a,receipt_pin="f"*64))["registration_claim_prepared"])
        self.registrars["organizations"][next(iter(self.private))]=next(iter(self.f.receivers["organizations"].values()))
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.registrars)
        self.assertFalse(mod.prepare_registration(**self.request())["registration_claim_prepared"])

    def test_registration_challenge_distinct(self):
        self.assertFalse(mod.prepare_registration(**self.request(digest("receipt-fresh")))["registration_claim_prepared"])
        self.assertFalse(mod.prepare_registration(**self.request(digest("distribution-fresh")))["registration_claim_prepared"])

    def test_fence_and_source_tamper(self):
        self.advance()
        self.assertFalse(self.audit(head="f"*64)["receipt_registry_valid"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM federation_receipt_registry")
            conn.execute("DROP TRIGGER receipt_registry_no_update")
        self.assertFalse(self.audit()["receipt_registry_valid"])


if __name__=="__main__":
    unittest.main()
