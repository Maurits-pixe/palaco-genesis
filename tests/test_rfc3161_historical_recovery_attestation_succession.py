"""v7.1 historical recovery witness succession and independent checkpoints."""
import copy
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("recovery_succession_v71","tools/rfc3161_historical_recovery_attestation_succession.py")
fixture=load("attestation_fixture_v70","tests/test_rfc3161_independent_recovery_attestation.py")


def nonce(label):
    return hashlib.sha256(label.encode()).hexdigest()


class RecoverySuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryAttestationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        head=self.f.start()
        self.att=self.f.args(head,1)
        self.att.pop("nonce")
        self.att.pop("signatures")
        origin=mod.prepare_recovery_succession_origin(self.att)
        self.assertTrue(origin["recovery_attestation_ledger_valid"],origin["reason"])
        self.context=origin["origin"]
        self.old=origin["genesis_roster"]
        self.head=origin["genesis_chain_sha256"]
        self.private=dict(self.f.private)
        self.checkpoint_private={sid:Ed25519PrivateKey.generate() for sid in ("checkpoint-x","checkpoint-y")}
        self.cp={"keys":{sid:k.public_key().public_bytes_raw().hex()
                         for sid,k in self.checkpoint_private.items()},
                 "organizations":{sid:sid+"-org" for sid in self.checkpoint_private},"revoked":[]}

    def successor(self,old,sid="recovery-c",revoke="recovery-a"):
        new=copy.deepcopy(old)
        new.update(revision=old["revision"]+1,previous_sha256=mod._pin(old))
        if sid not in self.private:
            self.private[sid]=Ed25519PrivateKey.generate()
        new["members"][sid]={"key":self.private[sid].public_key().public_bytes_raw().hex(),
                             "organization":sid+"-org"}
        new["revoked"]=sorted(set(old["revoked"])|{revoke})
        return new

    def entry(self,old,new,head,n=None):
        n=nonce("transition-one") if n is None else n
        raw=mod.registry._canonical(mod._transition(self.context,old,new,head,n))
        def sign(roster):
            return {sid:self.private[sid].sign(mod.TRANSITION_DOMAIN+raw).hex()
                    for sid in mod._active(roster)["keys"]}
        return {"successor":new,"nonce":n,"old_signatures":sign(old),"new_signatures":sign(new)}

    def inputs(self,entries=None,cp_nonce=None):
        entries=[self.entry(self.old,self.successor(self.old),self.head)] if entries is None else entries
        old,head=self.old,self.head
        for e in entries:
            old=e["successor"]
            head=mod._next(head,e)
        pin=mod.remote._digest(mod.CHECKPOINT_ROSTER_DOMAIN,self.cp)
        cp_nonce=nonce("checkpoint-one") if cp_nonce is None else cp_nonce
        claim=mod._checkpoint(self.context,old,head,pin,cp_nonce)
        raw=mod.registry._canonical(claim)
        return dict(attestation_inputs=self.att,transitions=entries,terminal_roster_pin=mod._pin(old),
            terminal_chain_pin=head,expected_revision=old["revision"],checkpoint_roster=self.cp,
            checkpoint_roster_pin=pin,checkpoint_nonce=cp_nonce,
            checkpoint_signatures={sid:k.sign(mod.CHECKPOINT_DOMAIN+raw).hex()
                                   for sid,k in self.checkpoint_private.items()},
            expected_checkpoint_pin=mod.remote._digest(mod.CHECKPOINT_DOMAIN,claim))

    def verify(self,args=None,**changes):
        return mod.verify_recovery_admission_checkpoint(**dict(self.inputs() if args is None else args,**changes))

    def test_signed_succession_checkpoint_no_admission(self):
        out=self.verify()
        self.assertTrue(out["independent_recovery_checkpoint_valid"],out["reason"])
        self.assertEqual(out["revoked_witness_ids"],["recovery-a"])
        self.assertFalse(out["recovery_admitted"])
        self.assertFalse(out["recovery_witness_roster_activated"])
        self.assertFalse(out["authorization_granted"])

    def test_genesis_and_two_successive_rotations(self):
        self.assertTrue(self.verify(self.inputs([]))["independent_recovery_checkpoint_valid"])
        one=self.entry(self.old,self.successor(self.old),self.head)
        new=one["successor"]
        two=self.entry(new,self.successor(new,"recovery-d","recovery-b"),
                       mod._next(self.head,one),nonce("transition-two"))
        out=self.verify(self.inputs([one,two]))
        self.assertTrue(out["independent_recovery_checkpoint_valid"],out["reason"])
        self.assertEqual(out["revoked_witness_ids"],["recovery-a","recovery-b"])

    def test_all_transition_and_checkpoint_quorums_required(self):
        args=self.inputs()
        for field in ("old_signatures","new_signatures"):
            bad=copy.deepcopy(args)
            sigs=bad["transitions"][0][field]
            sigs[next(iter(sigs))]="0"*128
            self.assertFalse(self.verify(bad)["independent_recovery_checkpoint_valid"])
        self.assertFalse(self.verify(args,checkpoint_signatures={"checkpoint-x":"0"*128,
            "checkpoint-y":"0"*128})["independent_recovery_checkpoint_valid"])

    def test_revocation_rollback_and_reassignment_denied(self):
        one=self.entry(self.old,self.successor(self.old),self.head)
        new=one["successor"]
        final=self.successor(new,"recovery-d","recovery-b")
        final["revoked"]=["recovery-b"]
        two=self.entry(new,final,mod._next(self.head,one),nonce("transition-two"))
        self.assertFalse(self.verify(self.inputs([one,two]))["independent_recovery_checkpoint_valid"])
        final=self.successor(new,"recovery-d","recovery-b")
        final["members"]["recovery-a"]["organization"]="rewritten-org"
        two=self.entry(new,final,mod._next(self.head,one),nonce("transition-two"))
        self.assertFalse(self.verify(self.inputs([one,two]))["independent_recovery_checkpoint_valid"])

    def test_historical_alias_and_upstream_role_collision(self):
        for field in ("key","organization"):
            new=self.successor(self.old)
            new["members"]["recovery-c"][field]=self.old["members"]["recovery-a"][field]
            one=self.entry(self.old,new,self.head)
            self.assertFalse(self.verify(self.inputs([one]))["independent_recovery_checkpoint_valid"])
        new=self.successor(self.old)
        new["members"]["recovery-c"]["organization"]=self.f.f.f.args["replica_roster"]["organizations"]["replica-x"]
        self.assertFalse(self.verify(self.inputs([self.entry(self.old,new,self.head)]))[
            "independent_recovery_checkpoint_valid"])

    def test_replay_across_attestation_transition_and_checkpoint(self):
        one=self.entry(self.old,self.successor(self.old),self.head,"c"*64)
        self.assertFalse(self.verify(self.inputs([one]))["independent_recovery_checkpoint_valid"])
        one=self.entry(self.old,self.successor(self.old),self.head)
        self.assertFalse(self.verify(self.inputs([one],one["nonce"]))["independent_recovery_checkpoint_valid"])
        self.assertFalse(self.verify(self.inputs([], "d"*64))["independent_recovery_checkpoint_valid"])

    def test_independent_checkpoint_cannot_use_revoked_witness_org(self):
        self.cp["organizations"]["checkpoint-x"]=self.old["members"]["recovery-a"]["organization"]
        self.assertFalse(self.verify()["independent_recovery_checkpoint_valid"])

    def test_external_pins_and_origin_rollback(self):
        args=self.inputs()
        for field in ("terminal_roster_pin","terminal_chain_pin","expected_checkpoint_pin",
                      "checkpoint_roster_pin"):
            self.assertFalse(self.verify(args,**{field:"f"*64})["independent_recovery_checkpoint_valid"])
        bad=copy.deepcopy(args)
        bad["attestation_inputs"]["head"]=mod.base.GENESIS
        bad["attestation_inputs"]["count"]=0
        self.assertFalse(self.verify(bad)["independent_recovery_checkpoint_valid"])


if __name__=="__main__":
    unittest.main()
