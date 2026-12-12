"""v6.8 durable temporal retrieval with synthetic signed remote responses."""
import base64
import copy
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

mod=load("temporal_retrieval_v68","tools/rfc3161_authenticated_temporal_replica_recovery.py")
fixture=load("replica_fixture_v67","tests/test_rfc3161_temporal_evidence_replication.py")


class RetrievalTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReplicationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.f.path+".retrieval"
        self.args=self.f.inputs()
        self.endpoints={"replica-x":{"host":"archive-x.example.com","ipv4":"8.8.8.8","spki_sha256":"a"*64},
                        "replica-y":{"host":"archive-y.example.com","ipv4":"1.1.1.1","spki_sha256":"b"*64}}
        self.policy=mod._policy(self.args,self.endpoints)
        self.pin=mod.remote._digest(mod.POLICY_DOMAIN,self.policy)

    def response(self,endpoint,nonce):
        sid=next(k for k,v in self.endpoints.items() if v==endpoint)
        with sqlite3.connect(self.path) as conn:
            raw=conn.execute("SELECT raw FROM temporal_retrieval ORDER BY seq DESC LIMIT 1").fetchone()[0]
        import json
        reservation=json.loads(raw)
        self.assertEqual(reservation["nonces"][sid],nonce)
        claim=mod._claim(sid,reservation)
        return mod.registry._canonical({"claim":claim,
            "signature_hex":self.f.private[sid].sign(mod.RESPONSE_DOMAIN+mod.registry._canonical(claim)).hex(),
            "snapshot_base64":base64.b64encode(bytes.fromhex(reservation["inputs"]["raw"])).decode("ascii")})

    def run_batch(self,head=mod.GENESIS,count=0,args=None):
        with patch.object(mod,"_retrieve",side_effect=self.response):
            return mod.retrieve_and_record_temporal_replicas(self.path,head,count,
                self.args if args is None else args,self.endpoints,self.pin)

    def audit(self,head,count):
        return mod.audit_temporal_retrieval_journal(self.path,head,count,self.policy,self.pin)

    def start(self):
        out=self.run_batch()
        self.assertTrue(out["authenticated_temporal_retrieval_recorded"],out["reason"])
        return out["journal_head_sha256"]

    def test_signed_remote_quorum_durable(self):
        head=self.start()
        out=self.audit(head,2)
        self.assertTrue(out["historical_remote_receipts_valid"],out["reason"])
        self.assertEqual(out["consumed_challenge_count"],3)
        self.assertFalse(out["authenticated_temporal_retrieval_recorded"])
        self.assertFalse(out["external_custody_proven"])
        self.assertFalse(out["authorization_granted"])

    def test_replayed_custody_and_request_nonce_denied(self):
        with patch.object(mod.secrets,"token_hex",side_effect=["2"*64,"3"*64]*2):
            head=self.start()
            self.assertFalse(self.run_batch(head,2,self.f.inputs(challenge="b"*64))[
                "authenticated_temporal_retrieval_recorded"])
        self.assertFalse(self.run_batch(head,2)["authenticated_temporal_retrieval_recorded"])

    def test_transport_failure_consumes_nonces(self):
        with patch.object(mod,"_retrieve",side_effect=OSError("offline")):
            out=mod.retrieve_and_record_temporal_replicas(self.path,mod.GENESIS,0,
                        self.args,self.endpoints,self.pin)
        self.assertTrue(out["temporal_retrieval_journal_valid"],out["reason"])
        self.assertFalse(out["authenticated_temporal_retrieval_recorded"])
        head=out["journal_head_sha256"]
        self.assertEqual(self.audit(head,2)["consumed_challenge_count"],3)
        self.assertFalse(self.run_batch(head,2)["authenticated_temporal_retrieval_recorded"])

    def test_crash_pending_abandon_and_fresh_batch(self):
        with patch.object(mod,"_retrieve",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mod.retrieve_and_record_temporal_replicas(self.path,mod.GENESIS,0,
                        self.args,self.endpoints,self.pin)
        with sqlite3.connect(self.path) as conn:
            head=conn.execute("SELECT digest FROM temporal_retrieval").fetchone()[0]
        self.assertEqual(self.audit(head,1)["pending_reservation_sha256"],head)
        self.assertFalse(self.run_batch(head,1,self.f.inputs(challenge="b"*64))[
            "authenticated_temporal_retrieval_recorded"])
        out=mod.abandon_temporal_retrieval(self.path,head,1,self.policy,self.pin)
        self.assertTrue(out["temporal_retrieval_journal_valid"],out["reason"])
        self.assertTrue(self.run_batch(out["journal_head_sha256"],2,self.f.inputs(challenge="b"*64))[
            "authenticated_temporal_retrieval_recorded"])

    def test_wrong_policy_and_private_endpoint_before_get(self):
        with patch.object(mod,"_retrieve") as fetch:
            self.assertFalse(mod.retrieve_and_record_temporal_replicas(self.path,mod.GENESIS,0,
                self.args,self.endpoints,"f"*64)["authenticated_temporal_retrieval_recorded"])
            endpoints=copy.deepcopy(self.endpoints)
            endpoints["replica-x"]["ipv4"]="127.0.0.1"
            pin=mod.remote._digest(mod.POLICY_DOMAIN,mod._policy(self.args,endpoints))
            self.assertFalse(mod.retrieve_and_record_temporal_replicas(self.path,mod.GENESIS,0,
                self.args,endpoints,pin)["authenticated_temporal_retrieval_recorded"])
            fetch.assert_not_called()

    def test_forged_remote_signature_denied(self):
        import json
        def forge(endpoint,nonce):
            value=json.loads(self.response(endpoint,nonce))
            value["signature_hex"]="0"*128
            return mod.registry._canonical(value)
        with patch.object(mod,"_retrieve",side_effect=forge):
            out=mod.retrieve_and_record_temporal_replicas(self.path,mod.GENESIS,0,
                        self.args,self.endpoints,self.pin)
        self.assertFalse(out["authenticated_temporal_retrieval_recorded"])
        self.assertTrue(out["temporal_retrieval_journal_valid"])

    def test_stale_anchor_and_tamper(self):
        head=self.start()
        self.assertFalse(self.run_batch()["authenticated_temporal_retrieval_recorded"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM temporal_retrieval")
            conn.execute("DROP TRIGGER temporal_retrieval_no_update")
            conn.execute("UPDATE temporal_retrieval SET raw=x'00' WHERE seq=1")
        self.assertFalse(self.audit(head,2)["temporal_retrieval_journal_valid"])

    def test_quarantined_extension_and_rollback(self):
        head=self.start()
        f=self.f.f.f.f
        f.path+=".fork"
        rival=f.append(f.event(f.gen,nonce="9"*64))
        self.assertTrue(rival["succession_ledger_valid"],rival["reason"])
        new=self.f.f.resign(self.f.f.args,rival["ledger_head_sha256"],1,f.gen,"e"*64)
        new["path"]=f.path
        out=self.f.f.append(new,self.f.head,1)
        self.assertTrue(out["temporal_quarantine_active"],out["reason"])
        candidate=self.f.inputs(out["evidence_head_sha256"],2,"b"*64,True)
        out=self.run_batch(head,2,candidate)
        self.assertTrue(out["authenticated_temporal_retrieval_recorded"],out["reason"])
        self.assertTrue(out["temporal_quarantine_active"])
        head=out["journal_head_sha256"]
        old=copy.deepcopy(self.args)
        old["challenge"]="c"*64
        claim=mod.replica._claim(old["expected_snapshot_sha256"],old["head"],old["count"],
                                self.f.config,self.f.pin,old["challenge"],False)
        old["signatures"]={sid:key.sign(mod.replica.RECEIPT_DOMAIN+mod.registry._canonical(claim)).hex()
                           for sid,key in self.f.private.items()}
        self.assertFalse(self.run_batch(head,4,old)["authenticated_temporal_retrieval_recorded"])


if __name__=="__main__":
    unittest.main()
