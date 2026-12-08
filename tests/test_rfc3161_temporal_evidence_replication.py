"""v6.7 genuine synthetic TSA and Ed25519 custody evidence regressions."""
import copy
import importlib.util
import os
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("temporal_replication_v67","tools/rfc3161_temporal_evidence_replication.py")
fixture=load("dual_tsa_fixture_v66","tests/test_rfc3161_durable_dual_tsa_evidence.py")


class ReplicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DurableTsaTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.head=self.f.start()
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("replica-x","replica-y")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        a=self.f.args
        self.config=tuple(a[k] for k in ("genesis_policy_pin","genesis_trust_pin","time_roster",
                    "time_roster_pin","tsa_policy","expected_tsa_policy_pin"))

    def inputs(self,head=None,count=1,challenge="a"*64,quarantine=False):
        head=self.head if head is None else head
        out=mod.export_temporal_snapshot(self.f.path,head,count,*self.config)
        self.assertTrue(out["dual_tsa_evidence_ledger_valid"],out["reason"])
        raw=out["snapshot_bytes"]
        claim=mod._claim(out["snapshot_sha256"],head,count,self.config,self.pin,challenge,quarantine)
        sig={sid:k.sign(mod.RECEIPT_DOMAIN+mod.registry._canonical(claim)).hex()
             for sid,k in self.private.items()}
        return dict(raw=raw,head=head,count=count,expected_snapshot_sha256=out["snapshot_sha256"],
            **dict(zip(("genesis_policy_pin","genesis_trust_pin","time_roster","time_roster_pin",
                        "tsa_policy","expected_tsa_policy_pin"),self.config)),
            replica_roster=self.roster,replica_roster_pin=self.pin,challenge=challenge,signatures=sig)

    def verify(self,args=None,**kw):
        return mod.verify_temporal_replica_receipts(**dict(self.inputs() if args is None else args,**kw))

    def test_signed_custody_claims_without_external_proof(self):
        out=self.verify()
        self.assertTrue(out["temporal_replica_receipts_valid"],out["reason"])
        self.assertFalse(out["external_custody_proven"])
        self.assertFalse(out["authorization_granted"])

    def test_snapshot_self_contained_after_database_removal(self):
        args=self.inputs()
        Path(self.f.path).unlink()
        self.assertTrue(self.verify(args)["temporal_replica_receipts_valid"])

    def test_tampered_snapshot_and_external_anchors_denied(self):
        args=self.inputs()
        for change in ({"raw":args["raw"]+b" "},{"head":"f"*64},{"count":2},
                       {"replica_roster_pin":"f"*64},{"expected_snapshot_sha256":"f"*64}):
            self.assertFalse(self.verify(args,**change)["temporal_replica_receipts_valid"])

    def test_forgery_nonce_binding_and_role_overlap(self):
        args=self.inputs()
        for change in ({"challenge":"b"*64},
                       {"signatures":dict(args["signatures"],**{"replica-x":"0"*128})}):
            self.assertFalse(self.verify(args,**change)["temporal_replica_receipts_valid"])
        self.roster["organizations"]["replica-x"]=self.config[2]["organizations"]["time-a"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.verify()["temporal_replica_receipts_valid"])

    def test_distinct_local_files_and_aliases(self):
        args=self.inputs()
        one,two=Path(self.f.path+".one"),Path(self.f.path+".two")
        one.write_bytes(args["raw"])
        two.write_bytes(args["raw"])
        paths={"replica-x":str(one),"replica-y":str(two)}
        out=mod.verify_stored_temporal_replicas(paths,**args)
        self.assertTrue(out["stored_temporal_replicas_valid"],out["reason"])
        two.unlink()
        os.link(one,two)
        self.assertFalse(mod.verify_stored_temporal_replicas(paths,**args)["stored_temporal_replicas_valid"])
        two.unlink()
        two.symlink_to(one)
        self.assertFalse(mod.verify_stored_temporal_replicas(paths,**args)["stored_temporal_replicas_valid"])

    def test_local_file_corruption_denied(self):
        args=self.inputs()
        one,two=Path(self.f.path+".one"),Path(self.f.path+".two")
        one.write_bytes(args["raw"])
        two.write_bytes(args["raw"][:-1]+b" ")
        self.assertFalse(mod.verify_stored_temporal_replicas(
            {"replica-x":str(one),"replica-y":str(two)},**args)["stored_temporal_replicas_valid"])

    def test_recovery_exact_and_strict_extension(self):
        old=self.inputs()
        same=self.inputs(challenge="b"*64)
        out=mod.verify_temporal_recovery_candidate(old,same)
        self.assertTrue(out["recovery_candidate_valid"],out["reason"])
        self.assertFalse(out["strict_extension"])
        new=self.f.resign(self.f.args,self.f.args["head"],1,self.f.f.f.gen,"e"*64)
        out=self.f.append(new,self.head,1)
        self.assertTrue(out["dual_tsa_evidence_recorded"],out["reason"])
        candidate=self.inputs(out["evidence_head_sha256"],2,"c"*64)
        out=mod.verify_temporal_recovery_candidate(old,candidate)
        self.assertTrue(out["recovery_candidate_valid"],out["reason"])
        self.assertTrue(out["strict_extension"])
        self.assertFalse(mod.verify_temporal_recovery_candidate(candidate,old)["recovery_candidate_valid"])

    def test_quarantine_survives_recovery(self):
        old=self.inputs()
        f=self.f.f.f
        f.path+=".fork"
        rival=f.append(f.event(f.gen,nonce="9"*64))
        self.assertTrue(rival["succession_ledger_valid"],rival["reason"])
        new=self.f.resign(self.f.args,rival["ledger_head_sha256"],1,f.gen,"e"*64)
        new["path"]=f.path
        out=self.f.append(new,self.head,1)
        self.assertTrue(out["temporal_quarantine_active"],out["reason"])
        candidate=self.inputs(out["evidence_head_sha256"],2,"b"*64,True)
        out=mod.verify_temporal_recovery_candidate(old,candidate)
        self.assertTrue(out["recovery_candidate_valid"],out["reason"])
        self.assertTrue(out["temporal_quarantine_active"])
        self.assertFalse(out["recovery_activated"])
        self.assertFalse(mod.verify_temporal_recovery_candidate(candidate,old)["recovery_candidate_valid"])

    def test_reused_recovery_challenge_denied(self):
        args=self.inputs()
        self.assertFalse(mod.verify_temporal_recovery_candidate(args,args)["recovery_candidate_valid"])


if __name__=="__main__":
    unittest.main()
