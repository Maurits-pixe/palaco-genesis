"""v7.6 signed quarantine replicas and physical sealed reconstruction."""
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

mod=load("quarantine_replication_v76","tools/rfc3161_quarantine_replication.py")
fixture=load("quarantine_fixture_v75","tests/test_rfc3161_cross_register_quarantine_enforcement.py")


class ReplicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DualQuarantineTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.seal=self.f.start()
        self.config={k:v for k,v in self.f.args().items() if k in mod.CONFIG_FIELDS}
        self.config["expected_seal_pin"]=self.seal
        out=mod.export_quarantine_replica(self.f.left,self.f.right,self.config)
        self.assertTrue(out["dual_register_quarantine_valid"],out["reason"])
        self.raw=out["package_bytes"]
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("replica-qa","replica-qb")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.parent=str(Path(self.f.left).parent)

    def args(self,nonce=None):
        nonce=hashlib.sha256(b"quarantine-replication-v76").hexdigest() if nonce is None else nonce
        claim=mod._claim(self.raw,self.config,self.pin,nonce)
        return dict(raw=self.raw,config=self.config,roster=self.roster,roster_pin=self.pin,nonce=nonce,
            signatures={sid:k.sign(mod.DOMAIN+mod.registry._canonical(claim)).hex()
                        for sid,k in self.private.items()})

    def verify(self,**changes):
        return mod.verify_quarantine_replica_claims(**dict(self.args(),**changes))

    def restore(self,**changes):
        return mod.reconstruct_quarantined_pair(**dict(self.args(),parent=self.parent,**changes))

    def test_independent_signed_claims_not_remote_custody(self):
        out=self.verify()
        self.assertTrue(out["quarantine_replica_claims_valid"],out["reason"])
        self.assertFalse(out["external_replication_proven"])
        self.assertFalse(out["distributed_enforcement_proven"])
        self.assertFalse(out["authorization_granted"])

    def test_reconstruct_both_fences_without_source_files(self):
        Path(self.f.left).unlink()
        Path(self.f.right).unlink()
        Path(self.f.f.path).unlink()
        out=self.restore()
        self.assertTrue(out["quarantine_pair_reconstructed"],out["reason"])
        self.assertTrue(out["handoff_quarantine_active"])
        left,right=out["recovery_paths"]
        for path in (left,right):
            with sqlite3.connect(path) as conn:
                for sql in ("INSERT INTO publication_handoffs VALUES (2,'x',x'00','y')",
                            "DELETE FROM publication_handoffs","UPDATE quarantine_custody SET raw=x'00'"):
                    with self.assertRaises(sqlite3.IntegrityError):
                        conn.execute(sql)
        self.assertTrue(mod.audit_quarantine_replica_pair(left,right,**self.args())[
            "quarantine_replica_pair_valid"])

    def test_repeated_reconstruction_never_overwrites(self):
        first=self.restore()
        second=self.restore()
        self.assertTrue(first["quarantine_pair_reconstructed"],first["reason"])
        self.assertTrue(second["quarantine_pair_reconstructed"],second["reason"])
        self.assertNotEqual(first["recovery_directory"],second["recovery_directory"])
        self.assertTrue(mod.audit_quarantine_replica_pair(*first["recovery_paths"],**self.args())[
            "quarantine_replica_pair_valid"])

    def test_forgery_and_pinned_bytes_denied(self):
        for changes in ({"raw":self.raw+b" "},{"roster_pin":"f"*64},{"nonce":"f"*64},
                        {"signatures":{"replica-qa":"0"*128,"replica-qb":"0"*128}}):
            self.assertFalse(self.verify(**changes)["quarantine_replica_claims_valid"])

    def test_custodian_role_and_nonce_overlap_denied(self):
        old=mod.json.loads(self.raw)["claim"]["challenge_sha256"]
        self.assertFalse(mod.verify_quarantine_replica_claims(**self.args(old))[
            "quarantine_replica_claims_valid"])
        self.roster["organizations"]["replica-qa"]=self.f.roster["organizations"]["custody-a"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.verify()["quarantine_replica_claims_valid"])

    def test_missing_fence_and_same_file_denied(self):
        out=self.restore()
        self.assertTrue(out["quarantine_pair_reconstructed"],out["reason"])
        left,right=out["recovery_paths"]
        self.assertFalse(mod.audit_quarantine_replica_pair(left,left,**self.args())[
            "quarantine_replica_pair_valid"])
        with sqlite3.connect(right) as conn:
            conn.execute("DROP TRIGGER quarantine_handoff_insert")
        self.assertFalse(mod.audit_quarantine_replica_pair(left,right,**self.args())[
            "quarantine_replica_pair_valid"])

    def test_second_build_failure_no_success_or_partial_directory(self):
        before=set(Path(self.parent).glob("palaco-quarantine-*"))
        original=mod._build
        def fail(path,*args):
            if path.endswith("view-b.sqlite"):
                raise OSError("synthetic write failure")
            original(path,*args)
        with patch.object(mod,"_build",side_effect=fail):
            self.assertFalse(self.restore()["quarantine_pair_reconstructed"])
        self.assertEqual(set(Path(self.parent).glob("palaco-quarantine-*")),before)

    def test_live_pair_tamper_prevents_export(self):
        with sqlite3.connect(self.f.right) as conn:
            conn.execute("DROP TRIGGER quarantine_custody_delete")
        self.assertFalse(mod.export_quarantine_replica(self.f.left,self.f.right,self.config)[
            "dual_register_quarantine_valid"])


if __name__=="__main__":
    unittest.main()
