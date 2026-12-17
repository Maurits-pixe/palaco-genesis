"""v11.2 real archive publication recovery and signed receipt continuity."""
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("publication_v112","tools/constitutional_conflict_archive_publication.py")
fixture=load("custody_fixture_v111","tests/test_constitutional_conflict_evidence_custody.py")
helper=fixture.fixture.fixture.fixture.fixture


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.CustodyTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.private,self.publishers=helper.roster("publication-witness")
        self.pin=mod.succession._pin(self.publishers)
        self.journal=str(Path(self.f.primary).parent.parent/"publication.sqlite")
        self.args=dict(self.f.args(),journal=self.journal,publishers=self.publishers,
                       publisher_pin=self.pin,publication_nonce="6"*64)
        p=mod.prepare_publication(**self.args)
        self.assertTrue(p["intent_prepared"],p["reason"])
        self.claim=p["claim"]
        self.sig=helper.sign(self.private,mod.INTENT_DOMAIN,self.claim)
        _,self.intent=mod._envelope(self.claim,self.sig,mod.INTENT_DOMAIN)
        self.cfg=dict(journal=self.journal,expected_intent_pin=self.intent,
                     expected_archive_pin=self.claim["custody_claim"]["archive_sha256"],
                     expected_head=self.f.config["head"],expected_count=self.f.config["count"],
                     custodians=self.f.roster,custody_pin=self.f.pin,
                     publishers=self.publishers,publisher_pin=self.pin)

    def start(self):
        out=mod.record_intent(**self.args,intent_signatures=self.sig,expected_intent_pin=self.intent)
        self.assertTrue(out["intent_recorded"],out["reason"])

    def recover(self):
        out=mod.recover_publication(**self.cfg)
        self.assertTrue(out["receipt_prepared"],out["reason"])
        sig=helper.sign(self.private,mod.RECEIPT_DOMAIN,out["claim"])
        _,pin=mod._envelope(out["claim"],sig,mod.RECEIPT_DOMAIN)
        return dict(self.cfg,receipt_signatures=sig,expected_receipt_pin=pin)

    def test_complete_publication(self):
        self.start()
        self.assertFalse(Path(self.f.primary).exists())
        a=self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])
        out=mod.audit_publication(**dict(self.cfg,expected_receipt_pin=a["expected_receipt_pin"]))
        self.assertTrue(out["publication_valid"],out["reason"])
        self.assertFalse(out["authorization_granted"])

    def test_interrupted_second_copy(self):
        self.start()
        write=mod.custody._write
        def fail_second(p,raw):
            if str(p)==self.f.replica:
                raise OSError("simulated failure")
            write(p,raw)
        with patch.object(mod.custody,"_write",side_effect=fail_second):
            self.assertFalse(mod.recover_publication(**self.cfg)["receipt_prepared"])
        self.assertTrue(Path(self.f.primary).exists())
        self.assertFalse(Path(self.f.replica).exists())
        a=self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])

    def test_source_loss_after_intent(self):
        self.start()
        paths=set()
        def remember(p):
            paths.add(p)
            return p
        mod.custody._map_paths(self.f.config,remember)
        for p in paths:
            Path(p).unlink()
        a=self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])

    def test_wrong_intent_pin(self):
        self.start()
        self.assertFalse(mod.recover_publication(**dict(self.cfg,expected_intent_pin="f"*64))["receipt_prepared"])
        self.assertFalse(Path(self.f.primary).exists())

    def test_wrong_archive_pin(self):
        self.start()
        self.assertFalse(mod.recover_publication(**dict(self.cfg,expected_archive_pin="f"*64))["receipt_prepared"])

    def test_pending_not_complete(self):
        self.start()
        self.recover()
        self.assertFalse(mod.audit_publication(**dict(self.cfg,expected_receipt_pin="f"*64))["publication_valid"])

    def test_existing_mismatch_never_overwritten(self):
        self.start()
        Path(self.f.replica).write_bytes(b"partial")
        self.assertFalse(mod.recover_publication(**self.cfg)["receipt_prepared"])
        self.assertEqual(Path(self.f.replica).read_bytes(),b"partial")
        self.assertFalse(Path(self.f.primary).exists())

    def test_invalid_receipt_signature(self):
        self.start()
        a=self.recover()
        self.assertFalse(mod.finalize_publication(**dict(a,receipt_signatures={}))["publication_recorded"])

    def test_invalid_intent_signature(self):
        self.assertFalse(mod.record_intent(**self.args,intent_signatures={},expected_intent_pin=self.intent)["intent_recorded"])
        self.assertFalse(Path(self.journal).exists())

    def test_overlapping_publishers(self):
        self.assertFalse(mod.prepare_publication(**dict(self.args,publishers=self.f.roster,
                         publisher_pin=self.f.pin))["intent_prepared"])

    def test_replace_fence(self):
        self.start()
        with sqlite3.connect(self.journal) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT OR REPLACE INTO intent VALUES(1,x'00',x'00','x')")

    def test_sync_failure_prevents_completion(self):
        self.start()
        a=self.recover()
        with patch.object(mod.os,"fsync",side_effect=OSError("simulated sync failure")):
            self.assertFalse(mod.finalize_publication(**a)["publication_recorded"])
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])

    def test_missing_copy_prevents_completion(self):
        self.start()
        a=self.recover()
        Path(self.f.replica).unlink()
        self.assertFalse(mod.finalize_publication(**a)["publication_recorded"])
        self.assertFalse(Path(self.f.replica).exists())
        self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])

    def test_duplicate_completion(self):
        self.start()
        a=self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])
        self.assertFalse(mod.finalize_publication(**a)["publication_recorded"])

    def test_completed_copy_tamper(self):
        self.start()
        a=self.recover()
        self.assertTrue(mod.finalize_publication(**a)["publication_recorded"])
        Path(self.f.replica).write_bytes(b"bad")
        self.assertFalse(mod.audit_publication(**dict(self.cfg,expected_receipt_pin=a["expected_receipt_pin"]))["publication_valid"])


if __name__=="__main__":
    unittest.main()
