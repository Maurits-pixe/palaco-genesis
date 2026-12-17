"""v11.3 real completed publication fixtures and exact history extension."""
import copy
import importlib.util
import shutil
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("registry_v113","tools/constitutional_conflict_publication_registry.py")
fixture=load("publication_fixture_v112","tests/test_constitutional_conflict_archive_publication.py")
helper=fixture.helper


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.p=fixture.PublicationTests()
        self.addCleanup(self.p.doCleanups)
        self.p.setUp()
        self.p.start()
        self.receipt=self.p.recover()
        self.assertTrue(mod.publication.finalize_publication(**self.receipt)["publication_recorded"])
        self.descriptor=dict(self.p.cfg,expected_receipt_pin=self.receipt["expected_receipt_pin"])
        self.private,self.witnesses=helper.roster("registry-witness")
        self.pin=mod.succession._pin(self.witnesses)
        self.origin=self.p.claim["custody_claim"]["origin_sha256"]
        self.path=str(Path(self.p.journal).with_name("registry.sqlite"))
        o=mod.prepare_origin(self.origin,self.witnesses,self.pin)
        self.assertTrue(o["history_valid"])
        self.start=o["registry_head_sha256"]
        self.cfg=dict(path=self.path,head=self.start,count=0,history=[],
                      history_origin=self.origin,witnesses=self.witnesses,witness_pin=self.pin)

    def signed(self,descriptor=None,nonce="5"*64):
        args=dict(self.cfg,descriptor=descriptor or self.descriptor,nonce=nonce)
        out=mod.prepare_successor(**args)
        self.assertTrue(out["successor_prepared"],out["reason"])
        args["signatures"]=helper.sign(self.private,mod.CLAIM_DOMAIN,out["claim"])
        return args

    def append(self,descriptor=None,nonce="5"*64):
        a=self.signed(descriptor,nonce)
        out=mod.record_successor(**a)
        self.assertTrue(out["successor_recorded"],out["reason"])
        self.cfg.update(head=out["registry_head_sha256"],count=out["publication_count"],
                        history=self.cfg["history"]+[copy.deepcopy(a["descriptor"])])
        return out

    def publish(self,config,label):
        root=Path(self.p.journal).parent
        a,b=root/(label+"-a"),root/(label+"-b")
        a.mkdir()
        b.mkdir()
        custody_nonce="14"*32
        publication_nonce="13"*32
        prepared=mod.custody.prepare_custody(config,self.p.f.roster,self.p.f.pin,custody_nonce)
        self.assertTrue(prepared["custody_prepared"],prepared["reason"])
        args=dict(self.p.args,config=config,journal=str(root/(label+".sqlite")),
                  primary=str(a/"evidence.bin"),replica=str(b/"evidence.bin"),
                  nonce=custody_nonce,publication_nonce=publication_nonce,
                  signatures=helper.sign(self.p.f.private,mod.custody.CLAIM_DOMAIN,prepared["claim"]))
        plan=mod.publication.prepare_publication(**args)
        self.assertTrue(plan["intent_prepared"],plan["reason"])
        sig=helper.sign(self.p.private,mod.publication.INTENT_DOMAIN,plan["claim"])
        _,intent=mod.publication._envelope(plan["claim"],sig,mod.publication.INTENT_DOMAIN)
        self.assertTrue(mod.publication.record_intent(**args,intent_signatures=sig,
                       expected_intent_pin=intent)["intent_recorded"])
        d=dict(self.p.cfg,journal=args["journal"],expected_intent_pin=intent,
               expected_archive_pin=prepared["claim"]["archive_sha256"],
               expected_head=config["head"],expected_count=config["count"])
        rec=mod.publication.recover_publication(**d)
        self.assertTrue(rec["receipt_prepared"],rec["reason"])
        sig=helper.sign(self.p.private,mod.publication.RECEIPT_DOMAIN,rec["claim"])
        _,pin=mod.publication._envelope(rec["claim"],sig,mod.publication.RECEIPT_DOMAIN)
        self.assertTrue(mod.publication.finalize_publication(**d,receipt_signatures=sig,
                       expected_receipt_pin=pin)["publication_recorded"])
        return dict(d,expected_receipt_pin=pin)

    def same_view(self,view,label):
        same=copy.deepcopy(view)
        same["path"]=str(Path(view["path"]).with_name(label+".sqlite"))
        shutil.copyfile(view["path"],same["path"])
        return same

    def extended(self):
        c=self.p.f.f
        right=c.f.right
        c.append([right,self.same_view(right,"extended")],"8"*64)
        return self.publish(c.current(),"extension")

    def alternative(self):
        c=self.p.f.f
        left=c.f.left
        # Keep the copied branch distinct from publish(..., "alternative") journal.
        views=[left,self.same_view(left,"alternative-branch")]
        cfg=dict(c.current(),path=str(Path(c.path).with_name("alternative-history.sqlite")),
                 head=c.start,count=0,history=[])
        a=dict(cfg,views=views,nonce="8"*64)
        prepared=mod.continuity.prepare_observation(**a)
        self.assertTrue(prepared["observation_prepared"],prepared["reason"])
        sig=helper.sign(c.f.private,mod.continuity.CLAIM_DOMAIN,prepared["claim"])
        out=mod.continuity.record_observation(**a,signatures=sig)
        self.assertTrue(out["observation_recorded"],out["reason"])
        cfg.update(head=out["ledger_head_sha256"],count=out["event_count"],history=[views])
        return self.publish(cfg,"alternative")

    def test_genesis_read_only(self):
        self.assertTrue(mod.audit_registry(**self.cfg)["history_valid"])
        self.assertFalse(Path(self.path).exists())

    def test_complete_publication_and_sticky_conflict(self):
        out=self.append()
        self.assertTrue(out["historical_conflict_recorded"])
        self.assertEqual(out["historical_event_count"],1)
        self.assertTrue(mod.audit_registry(**self.cfg)["history_valid"])
        self.assertFalse(out["authorization_granted"])

    def test_strict_extension(self):
        self.append()
        out=self.append(self.extended(),"12"*32)
        self.assertEqual(out["historical_event_count"],2)
        self.assertTrue(out["historical_conflict_recorded"])
        self.assertTrue(mod.audit_registry(**self.cfg)["history_valid"])

    def test_duplicate_history_denied(self):
        self.append()
        self.assertFalse(mod.prepare_successor(**self.cfg,descriptor=self.descriptor,
                         nonce="12"*32)["successor_prepared"])

    def test_wrong_receipt_pin(self):
        self.assertFalse(mod.prepare_successor(**self.cfg,descriptor=dict(self.descriptor,
                         expected_receipt_pin="f"*64),nonce="5"*64)["successor_prepared"])

    def test_pending_publication_denied(self):
        with sqlite3.connect(self.p.journal) as conn:
            conn.execute("DROP TRIGGER completion_no_delete")
            conn.execute("DELETE FROM completion")
            conn.execute(mod.publication.FENCES["completion_no_delete"])
        self.assertFalse(mod.prepare_successor(**self.cfg,descriptor=self.descriptor,
                         nonce="5"*64)["successor_prepared"])

    def test_wrong_signatures(self):
        a=self.signed()
        self.assertFalse(mod.record_successor(**dict(a,signatures={}))["successor_recorded"])
        self.assertTrue(mod.audit_registry(**self.cfg)["history_valid"])
        self.assertTrue(mod.record_successor(**a)["successor_recorded"])

    def test_stale_external_anchor(self):
        self.append()
        self.assertFalse(mod.audit_registry(**dict(self.cfg,head=self.start))["history_valid"])

    def test_missing_archive_denies_historical_audit(self):
        self.append()
        Path(self.p.f.replica).unlink()
        self.assertFalse(mod.audit_registry(**self.cfg)["history_valid"])

    def test_compare_and_swap(self):
        a=self.signed()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:mod.record_successor(**a),range(2)))
        self.assertEqual(sum(x["successor_recorded"] for x in results),1)

    def test_replace_fence(self):
        self.append()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT OR REPLACE INTO publication_events VALUES(1,'x',x'00','x')")

    def test_witness_overlap(self):
        roster=self.descriptor["publishers"]
        pin=self.descriptor["publisher_pin"]
        origin=mod.prepare_origin(self.origin,roster,pin)
        cfg=dict(self.cfg,witnesses=roster,witness_pin=pin,head=origin["registry_head_sha256"])
        self.assertFalse(mod.prepare_successor(**cfg,descriptor=self.descriptor,nonce="5"*64)["successor_prepared"])

    def test_publication_journal_source_alias_denied(self):
        source=Path(self.p.f.config["path"])
        before=source.read_bytes()
        args=dict(self.p.args,journal=str(source))
        self.assertFalse(mod.publication.prepare_publication(**args)["intent_prepared"])
        self.assertEqual(source.read_bytes(),before)
        self.assertFalse(mod.publication.record_intent(**args,intent_signatures=self.p.sig,
                         expected_intent_pin=self.p.intent)["intent_recorded"])
        self.assertEqual(source.read_bytes(),before)

    def test_detached_fork_detection(self):
        a=self.signed()
        b=self.signed(self.alternative(),"12"*32)
        out=mod.compare_successors(**a,right={k:b[k] for k in ("descriptor","nonce","signatures")})
        self.assertTrue(out["comparison_valid"],out["reason"])
        self.assertTrue(out["fork_detected"])
        self.assertFalse(Path(self.path).exists())

    def test_detached_prefix_not_fork(self):
        a=self.signed()
        b=self.signed(self.extended(),"12"*32)
        out=mod.compare_successors(**a,right={k:b[k] for k in ("descriptor","nonce","signatures")})
        self.assertTrue(out["comparison_valid"],out["reason"])
        self.assertEqual(out["relation"],"PREFIX")
        self.assertFalse(out["fork_detected"])

    def test_rollback_copy(self):
        self.append()
        backup=self.path+".bak"
        shutil.copyfile(self.path,backup)
        self.append(self.extended(),"12"*32)
        self.assertFalse(mod.audit_registry(**dict(self.cfg,path=backup))["history_valid"])


if __name__=="__main__":
    unittest.main()
