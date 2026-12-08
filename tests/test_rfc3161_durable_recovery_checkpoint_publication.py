"""v7.2 durable checkpoint publication claims and split-history quarantine."""
import copy
import hashlib
import importlib.util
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

mod=load("recovery_publications_v72","tools/rfc3161_durable_recovery_checkpoint_publication.py")
fixture=load("recovery_succession_fixture_v71","tests/test_rfc3161_historical_recovery_attestation_succession.py")


def nonce(label):
    return hashlib.sha256(label.encode()).hexdigest()


class RecoveryPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoverySuccessionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.att["path"]+".publications"
        self.private={sid:Ed25519PrivateKey.generate() for sid in ("publication-x","publication-y")}
        self.roster={"keys":{sid:k.public_key().public_bytes_raw().hex() for sid,k in self.private.items()},
                     "organizations":{sid:sid+"-org" for sid in self.private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
        self.cp_pin=mod.remote._digest(mod.succession.CHECKPOINT_ROSTER_DOMAIN,self.f.cp)
        self.one=self.f.entry(self.f.old,self.f.successor(self.f.old),self.f.head)

    def inputs(self,entries=None,head=mod.GENESIS,count=0,cp_nonce=None,pub_nonce=None):
        cp=self.f.inputs([self.one] if entries is None else entries,cp_nonce)
        cp.pop("attestation_inputs")
        pub_nonce=nonce("publication-one") if pub_nonce is None else pub_nonce
        claim=mod._claim(self.f.context,cp,self.pin,head,count,pub_nonce)
        sigs={sid:k.sign(mod.PUBLICATION_DOMAIN+mod.registry._canonical(claim)).hex()
              for sid,k in self.private.items()}
        return dict(path=self.path,head=head,count=count,attestation_inputs=self.f.att,
            checkpoint_inputs=cp,checkpoint_roster_pin=self.cp_pin,publication_roster=self.roster,
            publication_roster_pin=self.pin,publication_nonce=pub_nonce,publication_signatures=sigs)

    def record(self,**changes):
        return mod.record_recovery_checkpoint_publication(**dict(self.inputs(),**changes))

    def audit(self,head,count):
        return mod.audit_recovery_checkpoint_publications(self.path,head,count,self.f.att,
            self.cp_pin,self.roster,self.pin)

    def start(self):
        out=self.record()
        self.assertTrue(out["recovery_publication_claim_recorded"],out["reason"])
        self.assertFalse(out["external_publication_proven"])
        self.assertFalse(out["recovery_admitted"])
        self.assertFalse(out["authorization_granted"])
        return out["publication_head_sha256"]

    def append(self,entries,head,count,cp_nonce=None,pub_nonce=None):
        return mod.record_recovery_checkpoint_publication(**self.inputs(entries,head,count,
            nonce("checkpoint-two") if cp_nonce is None else cp_nonce,
            nonce("publication-two") if pub_nonce is None else pub_nonce))

    def test_signed_publication_and_durable_audit(self):
        head=self.start()
        out=self.audit(head,1)
        self.assertTrue(out["recovery_publication_ledger_valid"],out["reason"])
        self.assertEqual(out["consumed_publication_checkpoint_nonces"],2)
        self.assertFalse(out["recovery_publication_frozen"])

    def test_repeat_history_and_strict_extension_not_conflict(self):
        head=self.start()
        out=self.append([self.one],head,1)
        self.assertTrue(out["recovery_publication_claim_recorded"],out["reason"])
        self.assertFalse(out["recovery_history_conflict"])
        old=self.one["successor"]
        two=self.f.entry(old,self.f.successor(old,"recovery-d","recovery-b"),
                         mod.succession._next(self.f.head,self.one),nonce("transition-two"))
        out=self.append([self.one,two],out["publication_head_sha256"],2,
                        nonce("checkpoint-three"),nonce("publication-three"))
        self.assertTrue(out["recovery_publication_claim_recorded"],out["reason"])
        self.assertFalse(out["recovery_history_conflict"])
        self.assertTrue(self.audit(out["publication_head_sha256"],3)["recovery_publication_ledger_valid"])

    def test_verified_fork_persists_and_freezes(self):
        head=self.start()
        rival=self.f.entry(self.f.old,self.f.successor(self.f.old,"recovery-d","recovery-b"),
                           self.f.head,nonce("rival-transition"))
        out=self.append([rival],head,1)
        self.assertTrue(out["recovery_publication_claim_recorded"],out["reason"])
        self.assertTrue(out["recovery_history_conflict"])
        self.assertEqual(out["divergence_revision"],2)
        head=out["publication_head_sha256"]
        self.assertTrue(self.audit(head,2)["recovery_publication_frozen"])
        self.assertFalse(self.append([rival],head,2,nonce("checkpoint-three"),
                                     nonce("publication-three"))["recovery_publication_claim_recorded"])

    def test_stale_prefix_and_external_anchor_denied(self):
        head=self.start()
        self.assertFalse(self.append([],head,1)["recovery_publication_claim_recorded"])
        self.assertFalse(self.record()["recovery_publication_claim_recorded"])
        self.assertFalse(self.audit(mod.GENESIS,0)["recovery_publication_ledger_valid"])

    def test_checkpoint_and_publication_replay_denied(self):
        head=self.start()
        self.assertFalse(self.append([self.one],head,1,pub_nonce=nonce("publication-one"))[
            "recovery_publication_claim_recorded"])
        self.assertFalse(self.append([self.one],head,1,cp_nonce=self.f.inputs()["checkpoint_nonce"])[
            "recovery_publication_claim_recorded"])
        self.assertFalse(self.append([self.one],head,1,pub_nonce=self.one["nonce"])[
            "recovery_publication_claim_recorded"])
        old=self.one["successor"]
        two=self.f.entry(old,self.f.successor(old,"recovery-d","recovery-b"),
                         mod.succession._next(self.f.head,self.one),nonce("publication-one"))
        self.assertFalse(self.append([self.one,two],head,1)["recovery_publication_claim_recorded"])

    def test_forgery_and_policy_substitution_denied(self):
        args=self.inputs()
        bad=copy.deepcopy(args)
        bad["checkpoint_inputs"]["checkpoint_signatures"]["checkpoint-x"]="0"*128
        self.assertFalse(mod.record_recovery_checkpoint_publication(**bad)["recovery_publication_claim_recorded"])
        for change in ({"publication_signatures":{"publication-x":"0"*128,"publication-y":"0"*128}},
                       {"checkpoint_roster_pin":"f"*64},{"publication_roster_pin":"f"*64}):
            self.assertFalse(self.record(**change)["recovery_publication_claim_recorded"])

    def test_historical_and_checkpoint_role_overlap_denied(self):
        for org in (self.f.old["members"]["recovery-a"]["organization"],
                    self.f.cp["organizations"]["checkpoint-x"]):
            self.roster["organizations"]["publication-x"]=org
            self.pin=mod.remote._digest(mod.ROSTER_DOMAIN,self.roster)
            self.assertFalse(self.record()["recovery_publication_claim_recorded"])

    def test_tamper_and_origin_alias_denied(self):
        self.assertFalse(self.record(path=self.f.att["path"])["recovery_publication_claim_recorded"])
        head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM recovery_publications")
            conn.execute("DROP TRIGGER recovery_publications_no_update")
            conn.execute("UPDATE recovery_publications SET raw=x'00'")
        self.assertFalse(self.audit(head,1)["recovery_publication_ledger_valid"])


if __name__=="__main__":
    unittest.main()
