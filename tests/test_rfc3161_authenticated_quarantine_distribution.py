"""v7.7 durable distribution with synthetic signed remote acknowledgments."""
import copy
import hashlib
import importlib.util
import json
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

mod=load("distribution_v77","tools/rfc3161_authenticated_quarantine_distribution.py")
fixture=load("replication_fixture_v76","tests/test_rfc3161_quarantine_replication.py")


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReplicationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.f.left+".distribution"
        self.endpoints={"replica-qa":{"host":"replica-a.example.com","ipv4":"8.8.8.8","spki_sha256":"a"*64},
                        "replica-qb":{"host":"replica-b.example.com","ipv4":"1.1.1.1","spki_sha256":"b"*64}}
        self.pin=mod.remote._digest(mod.POLICY_DOMAIN,
            mod._policy(self.f.config,self.f.roster,self.f.pin,self.endpoints))

    def args(self,head=mod.GENESIS,count=0,nonce=None):
        return dict(self.f.args(nonce),path=self.path,head=head,count=count,
                    endpoints=self.endpoints,policy_pin=self.pin)

    def response(self,endpoint,nonce,raw):
        sid=next(k for k,v in self.endpoints.items() if v==endpoint)
        with sqlite3.connect(self.path) as conn:
            event=json.loads(conn.execute("SELECT raw FROM quarantine_distribution ORDER BY seq DESC LIMIT 1").fetchone()[0])
        self.assertEqual(event["nonces"][sid],nonce)
        self.assertEqual(bytes.fromhex(event["package"]),raw)
        claim=mod._claim(sid,event,self.f.config,self.pin)
        return mod.registry._canonical({"claim":claim,"signature":self.f.private[sid].sign(
            mod.RECEIPT_DOMAIN+mod.registry._canonical(claim)).hex()})

    def batch(self,head=mod.GENESIS,count=0,nonce=None,**changes):
        with patch.object(mod,"_send",side_effect=self.response):
            return mod.distribute_quarantine_package(**dict(self.args(head,count,nonce),**changes))

    def audit_args(self,head,count):
        args=self.args(head,count)
        for k in ("raw","nonce","signatures"):
            args.pop(k)
        return args

    def audit(self,head,count):
        return mod.audit_quarantine_distribution(**self.audit_args(head,count))

    def start(self):
        out=self.batch()
        self.assertTrue(out["authenticated_distribution_receipts_recorded"],out["reason"])
        self.assertFalse(out["external_replication_proven"])
        self.assertFalse(out["distributed_enforcement_proven"])
        self.assertFalse(out["authorization_granted"])
        return out["journal_head_sha256"]

    def test_complete_signed_batch_and_offline_audit(self):
        head=self.start()
        out=self.audit(head,2)
        self.assertTrue(out["historical_distribution_receipts_valid"],out["reason"])
        self.assertEqual(out["consumed_challenge_count"],3)

    def test_replay_and_stale_anchor_denied(self):
        head=self.start()
        self.assertFalse(self.batch(head,2)["authenticated_distribution_receipts_recorded"])
        self.assertFalse(self.batch()["authenticated_distribution_receipts_recorded"])
        fresh=hashlib.sha256(b"fresh-replica-v77").hexdigest()
        out=self.batch(head,2,fresh)
        self.assertTrue(out["authenticated_distribution_receipts_recorded"],out["reason"])
        self.assertEqual(self.audit(out["journal_head_sha256"],4)["consumed_challenge_count"],6)

    def test_partial_failure_retains_verified_receipt_and_nonces(self):
        def partial(endpoint,nonce,raw):
            if endpoint==self.endpoints["replica-qb"]:
                raise OSError("offline")
            return self.response(endpoint,nonce,raw)
        with patch.object(mod,"_send",side_effect=partial):
            out=mod.distribute_quarantine_package(**self.args())
        self.assertTrue(out["distribution_journal_valid"],out["reason"])
        self.assertFalse(out["authenticated_distribution_receipts_recorded"])
        self.assertEqual(out["partial_receipt_count"],1)
        self.assertEqual(self.audit(out["journal_head_sha256"],2)["consumed_challenge_count"],3)

    def test_crash_abandon_and_fresh_batch(self):
        with patch.object(mod,"_send",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mod.distribute_quarantine_package(**self.args())
        with sqlite3.connect(self.path) as conn:
            head=conn.execute("SELECT digest FROM quarantine_distribution").fetchone()[0]
        self.assertEqual(self.audit(head,1)["pending_reservation_sha256"],head)
        fresh=hashlib.sha256(b"fresh-after-crash-v77").hexdigest()
        self.assertFalse(self.batch(head,1,fresh)["authenticated_distribution_receipts_recorded"])
        out=mod.abandon_quarantine_distribution(**self.audit_args(head,1))
        self.assertTrue(out["distribution_journal_valid"],out["reason"])
        self.assertTrue(self.batch(out["journal_head_sha256"],2,fresh)[
            "authenticated_distribution_receipts_recorded"])

    def test_bad_policy_and_private_endpoint_before_send(self):
        with patch.object(mod,"_send") as send:
            self.assertFalse(mod.distribute_quarantine_package(**dict(self.args(),policy_pin="f"*64))[
                "authenticated_distribution_receipts_recorded"])
            endpoints=copy.deepcopy(self.endpoints)
            endpoints["replica-qa"]["ipv4"]="127.0.0.1"
            pin=mod.remote._digest(mod.POLICY_DOMAIN,mod._policy(self.f.config,self.f.roster,self.f.pin,endpoints))
            self.assertFalse(mod.distribute_quarantine_package(**dict(self.args(),endpoints=endpoints,policy_pin=pin))[
                "authenticated_distribution_receipts_recorded"])
            send.assert_not_called()

    def test_forged_remote_receipt_denied(self):
        def forge(endpoint,nonce,raw):
            value=json.loads(self.response(endpoint,nonce,raw))
            value["signature"]="0"*128
            return mod.registry._canonical(value)
        with patch.object(mod,"_send",side_effect=forge):
            out=mod.distribute_quarantine_package(**self.args())
        self.assertTrue(out["distribution_journal_valid"],out["reason"])
        self.assertFalse(out["authenticated_distribution_receipts_recorded"])

    def test_request_nonce_collision_before_send(self):
        with patch.object(mod.secrets,"token_hex",return_value="f"*64),patch.object(mod,"_send") as send:
            self.assertFalse(mod.distribute_quarantine_package(**self.args())[
                "authenticated_distribution_receipts_recorded"])
            send.assert_not_called()

    def test_tamper_and_origin_alias_denied(self):
        with patch.object(mod,"_send") as send:
            self.assertFalse(mod.distribute_quarantine_package(**dict(self.args(),
                path=self.f.config["publication_inputs"]["path"]))["authenticated_distribution_receipts_recorded"])
            send.assert_not_called()
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM quarantine_distribution")
            conn.execute("DROP TRIGGER quarantine_distribution_no_update")
            conn.execute("UPDATE quarantine_distribution SET raw=x'00' WHERE seq=1")
        self.assertFalse(self.audit(head,2)["distribution_journal_valid"])


if __name__=="__main__":
    unittest.main()
