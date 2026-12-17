"""v18.2 real device admission, revocation and replay regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_device_registry_v182 as registry
import test_witness_publication_archive_receipt_attestation_device_exchange_v181 as fixtures
from witness_continuity_v63 import public_id,serialize
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class DeviceRegistryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.DeviceExchangeTests(methodName="test_equal_secret_and_distinct_roles")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"registry.sqlite"
        registry.initialize(self.path)
        self.common = dict(path=self.path,registry_id="9"*64,governors=self.roster)
        self.first = self.device(f.sender)
        self.second = self.device(f.receiver,self.first,"b"*64)
        self.final,a = f.finish_sender()
        self.header,self.frames,self.binding = registry.exchange.create_transfer(
            f.raw,f.args,f.f.export_keys,a,f.sender_key,f.receiver,4096)

    def device(self,key,prior=None,nonce="a"*64,action="ADMIT",**changes):
        args = dict(self.common,keys=self.keys,prior_head=ZERO if prior is None else prior["head"],
                    prior_count=0 if prior is None else prior["count"],nonce=nonce,action=action,device=key)
        args.update(changes)
        return registry.device_event(**args)

    def register(self,prior=None,nonce="c"*64,**changes):
        prior = self.second if prior is None else prior
        f = self.f
        args = dict(self.common,keys=self.keys,prior_head=prior["head"],prior_count=prior["count"],
                    nonce=nonce,args=f.args,offer_raw=f.offer,answer_raw=f.answer,finish_raw=self.final,
                    ephemeral=f.b,sender=f.sender,receiver_key=f.receiver_key,
                    header=self.header,header_pin=digest(self.header),binding=self.binding)
        args.update(changes)
        return registry.register_session(**args)

    def inspect(self,prior):
        return registry.inspect(**self.common,head=prior["head"],count=prior["count"])

    def check(self,prior,context):
        return registry.check_registered(**self.common,head=prior["head"],count=prior["count"],
                                         context=context)

    def test_admission_and_registration(self):
        result = self.register()
        self.assertEqual(self.inspect(result)["consumed_sessions"],1)
        self.assertEqual(self.check(result,result["context"])["authorization"],"DENY")

    def test_replay_different_nonce_denied(self):
        result = self.register()
        with self.assertRaises(EvidenceRejected):
            self.register(result,"d"*64)

    def test_permanent_revocation(self):
        revoked = self.device(self.f.sender,self.second,"d"*64,"REVOKE")
        self.assertIn(public_id(self.f.sender),self.inspect(revoked)["revoked"])
        with self.assertRaises(EvidenceRejected):
            self.device(self.f.sender,revoked,"e"*64)
        with self.assertRaises(EvidenceRejected):
            self.register(revoked)

    def test_revoked_registered_session_denied(self):
        result = self.register()
        revoked = self.device(self.f.receiver,result,"d"*64,"REVOKE")
        with self.assertRaises(EvidenceRejected):
            self.check(revoked,result["context"])

    def test_stale_anchor_denied(self):
        self.register()
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.second)

    def test_duplicate_admission(self):
        with self.assertRaises(EvidenceRejected):
            self.device(self.f.sender,self.second,"d"*64)

    def test_governor_device_overlap(self):
        with self.assertRaises(EvidenceRejected):
            self.device(self.keys[0].public_key(),self.second,"d"*64)

    def test_nonce_reuse_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.register(nonce="a"*64)

    def test_wrong_finish_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.register(finish_raw=self.f.answer)
        self.assertEqual(self.inspect(self.second)["consumed_sessions"],0)

    def test_wrong_header_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.register(header_pin=ZERO)

    def test_concurrent_replay_one_wins(self):
        def run():
            try:
                self.register()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_tampered_signature_denied(self):
        result = self.register()
        doc = json.loads(result["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE device_events SET payload=?,event_digest=? WHERE sequence=3",(raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(dict(result,head=digest(raw)))

    def test_post_insert_failure_rolls_back(self):
        real = registry._replay
        def fail(*args):
            if args[-1] == 3:
                raise EvidenceRejected("injected")
            return real(*args)
        with patch.object(registry,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.register()
        self.assertEqual(self.inspect(self.second)["consumed_sessions"],0)

    def test_read_only(self):
        result = self.register()
        before = self.path.read_bytes()
        self.check(result,result["context"])
        self.assertEqual(self.path.read_bytes(),before)
