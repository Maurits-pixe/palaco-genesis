"""v6.1 signed writer admission, historical trust and legacy-path rejection."""
import copy
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("writer_admission_v61", "tools/rfc3161_constitutional_writer_admission.py")
fixture = load("publication_fixture_v59", "tests/test_rfc3161_checkpoint_publication_incidents.py")


class WriterAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.PublicationIncidentTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path = self.f.db
        self.private = {sid: Ed25519PrivateKey.generate() for sid in ("writer-a","writer-b","writer-c")}
        self.roster = {"revision":1, "previous_sha256":"0"*64, "revoked":[],
            "members":{sid:{"key":k.public_key().public_bytes_raw().hex(),
                "organization":sid+"-org"} for sid,k in self.private.items() if sid!="writer-c"}}
        self.pin = mod._pin(self.roster)
        out = mod.enroll_empty_evidence_database(self.path,self.roster,self.pin)
        self.assertTrue(out["writer_registry_valid"],out["reason"])

    def pub(self, cp, head=mod.evidence.GENESIS, count=0, nonce="b"*64,
            writer="writer-a", trust=None, revision=1, publication_nonce="a"*64):
        args = self.f.args(cp,head=head,count=count,nonce=publication_nonce)
        payload = {k:v for k,v in args.items() if k not in ("path","head","count")}
        event = mod.publication_event(self.path,**payload)
        trust = self.pin if trust is None else trust
        raw = mod.registry._canonical(mod._claim(writer,nonce,self.pin,trust,revision,head,count,event))
        return dict(path=self.path,genesis_pin=self.pin,trust_pin=trust,revision=revision,
                    head=head,count=count,writer=writer,nonce=nonce,
                    signature=self.private[writer].sign(mod.DOMAIN+raw).hex(),**payload)

    def audit(self, head=mod.evidence.GENESIS,count=0,trust=None,revision=1):
        return mod.audit_managed_writer_registry(self.path,self.pin,
            self.pin if trust is None else trust,revision,head,count)

    def rotate(self, head=mod.evidence.GENESIS,count=0):
        successor=copy.deepcopy(self.roster)
        successor.update(revision=2,previous_sha256=self.pin,revoked=["writer-a"])
        successor["members"]["writer-c"]={"key":self.private["writer-c"].public_key().public_bytes_raw().hex(),
                                          "organization":"writer-c-org"}
        pin=mod._pin(successor)
        raw=mod.registry._canonical(mod.authority._transition(self.pin,pin,1,2,"c"*64))
        sign=lambda ids:{sid:self.private[sid].sign(mod.authority.TRANSITION_DOMAIN+raw).hex() for sid in ids}
        out=mod.record_writer_roster_transition(self.path,self.pin,self.pin,1,head,count,
                    successor,pin,"c"*64,sign(("writer-a","writer-b")),sign(("writer-b","writer-c")))
        self.assertTrue(out["trust_transition_recorded"],out["reason"])
        return pin

    def test_signed_admission_and_audit(self):
        args=self.pub(self.f.f.args(self.f.f.batch()))
        out=mod.record_managed_publication(**args)
        self.assertTrue(out["writer_admission_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertTrue(self.audit(out["evidence_head_sha256"],1)["writer_registry_valid"])

    def test_legacy_and_raw_insert_denied(self):
        cp=self.f.f.args(self.f.f.batch())
        self.assertFalse(self.f.publish(cp)["publication_receipts_recorded"])
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.Error):
                conn.execute("INSERT INTO checkpoint_evidence VALUES (1,?,?,?)",
                    (mod.evidence.GENESIS,b"{}","f"*64))
        self.assertTrue(self.audit()["writer_registry_valid"])

    def test_nonce_and_exact_payload_binding(self):
        args=self.pub(self.f.f.args(self.f.f.batch()))
        for changes in ({"nonce":"f"*64},{"writer":"writer-b"},{"signature":"0"*128},
                        {"publication_nonce":"d"*64},{"trust_pin":"f"*64}):
            self.assertFalse(mod.record_managed_publication(**dict(args,**changes))["writer_admission_recorded"])
        self.assertTrue(mod.record_managed_publication(**args)["writer_admission_recorded"])

    def test_rotation_revoked_writer_and_old_anchor_denied(self):
        cp=self.f.f.args(self.f.f.batch())
        old=self.pub(cp)
        pin=self.rotate()
        self.assertFalse(mod.record_managed_publication(**old)["writer_admission_recorded"])
        self.assertFalse(mod.record_managed_publication(**self.pub(cp,trust=pin,revision=2))[
            "writer_admission_recorded"])
        new=self.pub(cp,trust=pin,revision=2,writer="writer-c")
        out=mod.record_managed_publication(**new)
        self.assertTrue(out["writer_admission_recorded"],out["reason"])
        self.assertTrue(self.audit(out["evidence_head_sha256"],1,pin,2)["writer_registry_valid"])

    def test_historical_admission_remains_verifiable_after_revocation(self):
        out=mod.record_managed_publication(**self.pub(self.f.f.args(self.f.f.batch())))
        self.assertTrue(out["writer_admission_recorded"],out["reason"])
        head=out["evidence_head_sha256"]
        pin=self.rotate(head,1)
        self.assertTrue(self.audit(head,1,pin,2)["writer_registry_valid"])
        self.assertFalse(self.audit(head,1)["writer_registry_valid"])

    def test_writer_nonce_replay_across_publications(self):
        first=self.f.f.batch()
        cp=self.f.f.args(first)
        out=mod.record_managed_publication(**self.pub(cp))
        self.assertTrue(out["writer_admission_recorded"])
        second=self.f.f.batch(head=first["journal_head_sha256"],count=2)
        next_cp=self.f.f.args(second,prior_count=2,prior_head=first["journal_head_sha256"],
                           prior_checkpoint=cp["expected_checkpoint_sha256"],challenge="d"*64)
        args=self.pub(next_cp,head=out["evidence_head_sha256"],count=1,publication_nonce="e"*64)
        self.assertFalse(mod.record_managed_publication(**args)["writer_admission_recorded"])

    def test_managed_incident_freezes_all_publications(self):
        left=self.f.f.args(self.f.f.batch())
        other=self.f.f.f.db+".rival"
        right=self.f.f.args(self.f.f.batch(path=other),path=other)
        event=mod.incident_event(self.path,left,right)
        raw=mod.registry._canonical(mod._claim("writer-a","b"*64,self.pin,self.pin,1,
                                     mod.evidence.GENESIS,0,event))
        out=mod.record_managed_incident(self.path,self.pin,self.pin,1,mod.evidence.GENESIS,0,
              "writer-a","b"*64,self.private["writer-a"].sign(mod.DOMAIN+raw).hex(),left,right)
        self.assertTrue(out["split_view_incident_recorded"],out["reason"])
        cp=self.f.f.sign(dict(right,journal_id="other-journal"))
        self.assertFalse(mod.record_managed_publication(**self.pub(cp,head=out["evidence_head_sha256"],
            count=1,nonce="e"*64))["writer_admission_recorded"])

    def test_gate_tamper_detected(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER v61_checkpoint_evidence_insert")
        self.assertFalse(self.audit()["writer_registry_valid"])

    def test_admission_tampering_detected(self):
        out=mod.record_managed_publication(**self.pub(self.f.f.args(self.f.f.batch())))
        self.assertTrue(out["writer_admission_recorded"])
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER v61_writer_admission_update")
            conn.execute("UPDATE writer_admission SET signature=?",
                         ("0"*128,))
            conn.execute(mod.GATES["v61_writer_admission_update"])
        self.assertFalse(self.audit(out["evidence_head_sha256"],1)["writer_registry_valid"])

    def test_enrollment_cannot_overwrite_existing_registry(self):
        self.assertFalse(mod.enroll_empty_evidence_database(self.path,self.roster,self.pin)[
            "writer_registry_valid"])


if __name__=="__main__":
    unittest.main()
