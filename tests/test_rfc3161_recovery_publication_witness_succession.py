"""v7.3 durable handoff with independent anchor signatures."""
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

mod=load("publication_handoff_v73","tools/rfc3161_recovery_publication_witness_succession.py")
fixture=load("publication_fixture_v72","tests/test_rfc3161_durable_recovery_checkpoint_publication.py")


def nonce(label):
    return hashlib.sha256(label.encode()).hexdigest()


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryPublicationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.path+".handoffs"
        self.origin_inputs(self.f.start(),1)
        self.private=dict(self.f.private)
        self.anchor_private={sid:Ed25519PrivateKey.generate() for sid in ("anchor-x","anchor-y")}
        self.ar={"keys":{sid:k.public_key().public_bytes_raw().hex()
                         for sid,k in self.anchor_private.items()},
                 "organizations":{sid:sid+"-org" for sid in self.anchor_private},"revoked":[]}
        self.pin=mod.remote._digest(mod.ANCHOR_ROSTER_DOMAIN,self.ar)

    def origin_inputs(self,head,count):
        self.a=dict(path=self.f.path,head=head,count=count,attestation_inputs=self.f.f.att,
            checkpoint_roster_pin=self.f.cp_pin,publication_roster=self.f.roster,
            publication_roster_pin=self.f.pin)
        out=mod.prepare_publication_handoff_origin(self.a)
        self.assertTrue(out["recovery_publication_ledger_valid"],out["reason"])
        self.context,self.old=out["origin"],out["genesis_roster"]

    def successor(self,old,sid="publication-z",revoked="publication-x"):
        new=copy.deepcopy(old)
        new.update(revision=old["revision"]+1,previous_sha256=mod._pin(old))
        if sid not in self.private:
            self.private[sid]=Ed25519PrivateKey.generate()
        new["members"][sid]={"key":self.private[sid].public_key().public_bytes_raw().hex(),
                             "organization":sid+"-org"}
        new["revoked"]=sorted(set(old["revoked"])|{revoked})
        return new

    def event(self,old,new,head=mod.GENESIS,count=0,n=None,an=None):
        n=nonce("handoff-"+str(count)) if n is None else n
        an=nonce("anchor-"+str(count)) if an is None else an
        claim=mod._transition(self.context,old,new,head,count,n,self.pin)
        raw=mod.registry._canonical(claim)
        def sign(roster):
            return {sid:self.private[sid].sign(mod.TRANSITION_DOMAIN+raw).hex()
                    for sid in mod.succession._active(roster)["keys"]}
        osigs,nsigs=sign(old),sign(new)
        raw=mod.registry._canonical(mod._anchor_claim(claim,osigs,nsigs,an))
        return dict(successor=new,nonce=n,old_signatures=osigs,new_signatures=nsigs,anchor_nonce=an,
                    anchor_signatures={sid:k.sign(mod.ANCHOR_DOMAIN+raw).hex()
                                       for sid,k in self.anchor_private.items()})

    def record(self,event=None,old=None,head=mod.GENESIS,count=0,**changes):
        old=self.old if old is None else old
        event=self.event(old,self.successor(old),head,count) if event is None else event
        args=dict(path=self.path,head=head,count=count,publication_inputs=self.a,
            anchor_roster=self.ar,anchor_roster_pin=self.pin,expected_current_roster_pin=mod._pin(old),
            event=event)
        return mod.record_publication_witness_handoff(**dict(args,**changes))

    def audit(self,head,count,roster):
        return mod.audit_publication_witness_handoffs(self.path,head,count,self.a,self.ar,self.pin,
                                                       mod._pin(roster))

    def start(self):
        new=self.successor(self.old)
        out=self.record(self.event(self.old,new))
        self.assertTrue(out["publication_witness_handoff_recorded"],out["reason"])
        self.assertFalse(out["publication_witness_roster_activated"])
        self.assertFalse(out["external_anchor_published"])
        self.assertFalse(out["authorization_granted"])
        return new,out["handoff_head_sha256"]

    def test_two_successive_handoffs_and_durable_audit(self):
        new,head=self.start()
        final=self.successor(new,"publication-w","publication-y")
        out=self.record(self.event(new,final,head,1),new,head,1)
        self.assertTrue(out["publication_witness_handoff_recorded"],out["reason"])
        out=self.audit(out["handoff_head_sha256"],2,final)
        self.assertTrue(out["publication_handoff_ledger_valid"],out["reason"])
        self.assertEqual(out["revoked_witness_ids"],["publication-x","publication-y"])
        self.assertEqual(out["consumed_handoff_nonce_count"],4)

    def test_three_quorums_and_anchor_binding(self):
        event=self.event(self.old,self.successor(self.old))
        for field in ("old_signatures","new_signatures","anchor_signatures"):
            bad=copy.deepcopy(event)
            bad[field][next(iter(bad[field]))]="0"*128
            self.assertFalse(self.record(bad)["publication_witness_handoff_recorded"])

    def test_replay_and_prior_pins(self):
        new,head=self.start()
        final=self.successor(new,"publication-w","publication-y")
        for n in (nonce("handoff-0"),nonce("anchor-0"),self.f.one["nonce"]):
            e=self.event(new,final,head,1,n)
            self.assertFalse(self.record(e,new,head,1)["publication_witness_handoff_recorded"])
        self.assertFalse(self.record()["publication_witness_handoff_recorded"])
        self.assertFalse(self.audit(head,1,self.old)["publication_handoff_ledger_valid"])

    def test_revocation_rollback_and_historical_alias_denied(self):
        new,head=self.start()
        final=self.successor(new,"publication-w","publication-y")
        final["revoked"]=["publication-y"]
        self.assertFalse(self.record(self.event(new,final,head,1),new,head,1)[
            "publication_witness_handoff_recorded"])
        final=self.successor(new,"publication-w","publication-y")
        final["members"]["publication-w"]["key"]=self.old["members"]["publication-x"]["key"]
        self.assertFalse(self.record(self.event(new,final,head,1),new,head,1)[
            "publication_witness_handoff_recorded"])

    def test_anchor_overlap_with_revoked_identity_denied(self):
        self.ar["organizations"]["anchor-x"]=self.old["members"]["publication-x"]["organization"]
        self.pin=mod.remote._digest(mod.ANCHOR_ROSTER_DOMAIN,self.ar)
        self.assertFalse(self.record()["publication_witness_handoff_recorded"])

    def test_new_witness_cannot_overlap_checkpoint_or_recovery_role(self):
        for org in (self.f.f.cp["organizations"]["checkpoint-x"],
                    self.f.f.old["members"]["recovery-a"]["organization"]):
            new=self.successor(self.old)
            new["members"]["publication-z"]["organization"]=org
            self.assertFalse(self.record(self.event(self.old,new))["publication_witness_handoff_recorded"])

    def test_conflict_quarantine_inherited(self):
        rival=self.f.f.entry(self.f.f.old,self.f.f.successor(self.f.f.old,"recovery-d","recovery-b"),
                             self.f.f.head,nonce("rival-handoff"))
        out=self.f.append([rival],self.a["head"],1)
        self.assertTrue(out["recovery_publication_frozen"],out["reason"])
        self.origin_inputs(out["publication_head_sha256"],2)
        new,head=self.start()
        out=self.audit(head,1,new)
        self.assertTrue(out["publication_handoff_ledger_valid"],out["reason"])
        self.assertTrue(out["recovery_publication_frozen"])
        self.assertTrue(out["temporal_quarantine_active"])

    def test_tampering_and_source_alias_denied(self):
        self.assertFalse(self.record(path=self.a["path"])["publication_witness_handoff_recorded"])
        new,head=self.start()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM publication_handoffs")
            conn.execute("DROP TRIGGER publication_handoffs_no_update")
            conn.execute("UPDATE publication_handoffs SET raw=x'00'")
        self.assertFalse(self.audit(head,1,new)["publication_handoff_ledger_valid"])


if __name__=="__main__":
    unittest.main()
