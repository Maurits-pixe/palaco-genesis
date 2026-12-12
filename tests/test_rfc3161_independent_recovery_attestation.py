"""v7.0 exact physical recovery attestations and durable replay tests."""
import copy
import importlib.util
import os
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("recovery_attestation_v70","tools/rfc3161_independent_recovery_attestation.py")
fixture=load("reconstruction_fixture_v69","tests/test_rfc3161_verified_temporal_reconstruction.py")


class RecoveryAttestationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ReconstructionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        out=self.f.build()
        self.assertTrue(out["physical_reconstruction_valid"],out["reason"])
        self.manifest=out["recovery_manifest_sha256"]
        self.recovery=self.f.args()
        self.path=self.f.dest+".attestations"
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("recovery-a","recovery-b")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        subject=mod.prepare_recovery_attestation_subject(self.recovery,self.manifest)
        self.assertTrue(subject["physical_reconstruction_valid"],subject["reason"])
        self.subject=subject["attestation_subject"]

    def args(self,head=mod.GENESIS,count=0,nonce="c"*64):
        claim=mod._claim(self.subject,self.pin,head,count,nonce)
        sig={sid:k.sign(mod.CLAIM_DOMAIN+mod.registry._canonical(claim)).hex()
             for sid,k in self.private.items()}
        return dict(path=self.path,head=head,count=count,recovery_inputs=self.recovery,
            expected_manifest_pin=self.manifest,expected_file_sha256=self.subject["file_sha256"],
            roster=self.roster,roster_pin=self.pin,nonce=nonce,signatures=sig)

    def record(self,**changes):
        return mod.record_independent_recovery_attestation(**dict(self.args(),**changes))

    def audit(self,head,count):
        args=self.args(head,count)
        args.pop("nonce")
        args.pop("signatures")
        return mod.audit_independent_recovery_attestations(**args)

    def start(self):
        out=self.record()
        self.assertTrue(out["independent_recovery_attestation_recorded"],out["reason"])
        self.assertFalse(out["recovery_admitted"])
        self.assertFalse(out["authorization_granted"])
        return out["attestation_head_sha256"]

    def test_signed_exact_file_and_durable_audit(self):
        head=self.start()
        out=self.audit(head,1)
        self.assertTrue(out["constitutional_recovery_review_valid"],out["reason"])
        self.assertEqual(out["consumed_attestation_nonce_count"],1)

    def test_replay_and_stale_anchor_denied(self):
        head=self.start()
        self.assertFalse(self.record()["independent_recovery_attestation_recorded"])
        self.assertFalse(mod.record_independent_recovery_attestation(**self.args(head,1))[
            "independent_recovery_attestation_recorded"])
        # The source TSA challenge is already consumed, even with fresh valid signatures.
        self.assertFalse(mod.record_independent_recovery_attestation(**self.args(head,1,"d"*64))[
            "independent_recovery_attestation_recorded"])
        out=mod.record_independent_recovery_attestation(**self.args(head,1,"7"*64))
        self.assertTrue(out["independent_recovery_attestation_recorded"],out["reason"])
        self.assertEqual(self.audit(out["attestation_head_sha256"],2)["consumed_attestation_nonce_count"],2)

    def test_wrong_pins_and_forged_or_incomplete_quorum_denied(self):
        args=self.args()
        for change in ({"expected_file_sha256":"f"*64},{"expected_manifest_pin":"f"*64},
                       {"roster_pin":"f"*64},{"nonce":"d"*64},
                       {"signatures":{"recovery-a":"0"*128,"recovery-b":"0"*128}},
                       {"signatures":{"recovery-a":args["signatures"]["recovery-a"]}}):
            self.assertFalse(self.record(**change)["independent_recovery_attestation_recorded"])

    def test_replica_role_overlap_denied(self):
        self.roster["organizations"]["recovery-a"]=self.f.f.args["replica_roster"]["organizations"]["replica-x"]
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(self.record()["independent_recovery_attestation_recorded"])

    def test_retrieval_custody_challenge_reuse_denied(self):
        self.assertFalse(mod.record_independent_recovery_attestation(**self.args(
            nonce=self.f.f.args["challenge"]))["independent_recovery_attestation_recorded"])

    def test_readonly_and_sidecar_and_alias_required(self):
        p=Path(self.f.dest)
        os.chmod(p,0o600)
        self.assertFalse(self.record()["independent_recovery_attestation_recorded"])
        os.chmod(p,0o400)
        side=Path(str(p)+"-wal")
        side.write_bytes(b"unexpected")
        self.assertFalse(self.record()["independent_recovery_attestation_recorded"])
        side.unlink()
        alias=Path(str(p)+".alias")
        os.link(p,alias)
        self.assertFalse(self.record()["independent_recovery_attestation_recorded"])

    def test_exact_physical_mutation_denied_even_logically_equivalent(self):
        head=self.start()
        p=Path(self.f.dest)
        os.chmod(p,0o600)
        with sqlite3.connect(p) as conn:
            conn.execute("PRAGMA user_version=1")
        os.chmod(p,0o400)
        self.assertFalse(self.audit(head,1)["recovery_attestation_ledger_valid"])

    def test_attestation_tamper_detected(self):
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM recovery_attestations")
            conn.execute("DROP TRIGGER recovery_attestations_no_update")
            conn.execute("UPDATE recovery_attestations SET raw=x'00'")
        self.assertFalse(self.audit(head,1)["recovery_attestation_ledger_valid"])


if __name__=="__main__":
    unittest.main()
