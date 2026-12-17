"""v6.9 isolated reconstruction with genuine synthetic signed evidence."""
import copy
import importlib.util
import os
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

mod=load("reconstruction_v69","tools/rfc3161_verified_temporal_reconstruction.py")
fixture=load("retrieval_fixture_v68","tests/test_rfc3161_authenticated_temporal_replica_recovery.py")


class ReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RetrievalTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.head=self.f.start()
        self.dest=self.f.path+".recovered.sqlite"

    def args(self,head=None,count=2,source=None):
        a=self.f.args if source is None else source
        return dict(journal_path=self.f.path,journal_head=self.head if head is None else head,
                    journal_count=count,policy=self.f.policy,policy_pin=self.f.pin,
                    expected_snapshot=a["expected_snapshot_sha256"],expected_head=a["head"],
                    expected_count=a["count"],destination=self.dest)

    def build(self,**changes):
        return mod.reconstruct_isolated_temporal_evidence(**dict(self.args(),**changes))

    def test_completed_batch_reconstructed_and_audited(self):
        out=self.build()
        self.assertTrue(out["physical_reconstruction_valid"],out["reason"])
        self.assertFalse(out["recovery_activated"])
        self.assertFalse(out["authorization_granted"])
        audit=mod.audit_isolated_temporal_reconstruction(**self.args(),
                              expected_manifest_sha256=out["recovery_manifest_sha256"])
        self.assertTrue(audit["recovery_file_audit_valid"],audit["reason"])
        self.assertEqual(os.stat(self.dest).st_mode&0o222,0)

    def test_existing_destination_and_symlink_not_replaced(self):
        p=Path(self.dest)
        p.write_bytes(b"existing")
        self.assertFalse(self.build()["physical_reconstruction_valid"])
        self.assertEqual(p.read_bytes(),b"existing")
        p.unlink()
        p.symlink_to(p.with_name("missing"))
        self.assertFalse(self.build()["physical_reconstruction_valid"])
        self.assertTrue(p.is_symlink())

    def test_racing_destination_not_replaced(self):
        original=mod.os.link
        def race(src,dst,**kw):
            Path(self.dest).write_bytes(b"winner")
            return original(src,dst,**kw)
        with patch.object(mod.os,"link",side_effect=race):
            out=self.build()
        self.assertFalse(out["physical_reconstruction_valid"])
        self.assertEqual(Path(self.dest).read_bytes(),b"winner")

    def test_stale_or_wrong_independent_anchors_denied(self):
        for changes in ({"journal_head":"f"*64},{"expected_snapshot":"f"*64},
                       {"expected_head":"f"*64},{"expected_count":2},{"policy_pin":"f"*64}):
            self.assertFalse(self.build(**changes)["physical_reconstruction_valid"])
        self.assertFalse(Path(self.dest).exists())

    def test_failed_latest_batch_cannot_restore_previous_success(self):
        args=self.f.f.inputs(challenge="b"*64)
        with patch.object(fixture.mod,"_retrieve",side_effect=OSError("offline")):
            out=fixture.mod.retrieve_and_record_temporal_replicas(self.f.path,self.head,2,
                                    args,self.f.endpoints,self.f.pin)
        self.assertTrue(out["temporal_retrieval_journal_valid"],out["reason"])
        self.assertFalse(mod.reconstruct_isolated_temporal_evidence(**self.args(
            out["journal_head_sha256"],4,args))["physical_reconstruction_valid"])
        self.assertFalse(Path(self.dest).exists())

    def test_seal_blocks_legacy_insert_and_tamper_detected(self):
        out=self.build()
        self.assertTrue(out["physical_reconstruction_valid"],out["reason"])
        os.chmod(self.dest,0o600)
        with sqlite3.connect(self.dest) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO dual_tsa_evidence VALUES (2,?,?,?)",
                             (self.f.args["head"],b"{}","f"*64))
            conn.execute("DROP TRIGGER reconstruction_sealed")
        os.chmod(self.dest,0o400)
        self.assertFalse(mod.audit_isolated_temporal_reconstruction(**self.args(),
                 expected_manifest_sha256=out["recovery_manifest_sha256"])["recovery_file_audit_valid"])

    def test_stage_verification_failure_never_publishes(self):
        with patch.object(mod,"_audit_file",side_effect=ValueError("verification failure")):
            self.assertFalse(self.build()["physical_reconstruction_valid"])
        self.assertFalse(Path(self.dest).exists())

    def test_quarantined_recovery_stays_quarantined(self):
        f=self.f.f.f.f.f
        f.path+=".fork"
        rival=f.append(f.event(f.gen,nonce="9"*64))
        self.assertTrue(rival["succession_ledger_valid"],rival["reason"])
        new=self.f.f.f.resign(self.f.f.f.args,rival["ledger_head_sha256"],1,f.gen,"e"*64)
        new["path"]=f.path
        out=self.f.f.f.append(new,self.f.f.head,1)
        self.assertTrue(out["temporal_quarantine_active"],out["reason"])
        candidate=self.f.f.inputs(out["evidence_head_sha256"],2,"b"*64,True)
        out=self.f.run_batch(self.head,2,candidate)
        self.assertTrue(out["authenticated_temporal_retrieval_recorded"],out["reason"])
        args=self.args(out["journal_head_sha256"],4,candidate)
        recovered=mod.reconstruct_isolated_temporal_evidence(**args)
        self.assertTrue(recovered["physical_reconstruction_valid"],recovered["reason"])
        self.assertTrue(recovered["temporal_quarantine_active"])
        self.assertTrue(mod.audit_isolated_temporal_reconstruction(**args,
             expected_manifest_sha256=recovered["recovery_manifest_sha256"])["temporal_quarantine_active"])


if __name__=="__main__":
    unittest.main()
