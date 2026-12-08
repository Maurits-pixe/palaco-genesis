"""v6.2 independent governance, audit and role boundary regressions."""
import copy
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


mod=load("roles_v62","tools/rfc3161_independent_governance_roles.py")
fixture=load("writer_fixture_v61","tests/test_rfc3161_constitutional_writer_admission.py")


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.WriterAdmissionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path=self.f.path
        self.gov={x:Ed25519PrivateKey.generate() for x in ("govern-a","govern-b")}
        self.audit_keys={x:Ed25519PrivateKey.generate() for x in ("audit-a","audit-b")}
        self.policy={"schema_version":"6.2.0","registry_id":"registry-one","trust_pin":self.f.pin,
                     "roles":{"governance":self.roster(self.gov),"auditor":self.roster(self.audit_keys),
                     "writer":self.roster({k:v for k,v in self.f.private.items() if k!="writer-c"}),
                     "archive":{"keys":self.f.f.keys,"organizations":self.f.f.orgs,"revoked":[]},
                     "checkpoint":{"keys":self.f.f.f.keys,"organizations":self.f.f.f.orgs,"revoked":[]}}}
        self.pin=mod._policy_pin(self.policy)

    def roster(self,private):
        return {"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in private.items()},
                "organizations":{k:k+"-org" for k in private},"revoked":[]}

    def enroll(self,policy=None):
        p=self.policy if policy is None else policy
        sig={k:v.sign(mod.POLICY_DOMAIN+mod.registry._canonical(p)).hex() for k,v in self.gov.items()}
        return mod.enroll_independent_roles(self.path,self.f.pin,p,mod._policy_pin(p),sig)

    def enable(self):
        out=self.enroll()
        self.assertTrue(out["independent_role_policy_valid"],out["reason"])

    def args(self,cp,**kw):
        base=self.f.pub(cp,**kw)
        payload={k:v for k,v in base.items() if k not in (
            "path","genesis_pin","trust_pin","revision","head","count","writer","nonce","signature")}
        event=mod.writer.publication_event(self.path,**payload)
        claim=mod.writer._claim(base["writer"],base["nonce"],self.f.pin,self.f.pin,1,
                               base["head"],base["count"],event)
        nonce="c"*64
        raw=mod.registry._canonical(mod._audit_claim(self.pin,claim,base["signature"],nonce))
        sig={k:v.sign(mod.AUDIT_DOMAIN+raw).hex() for k,v in self.audit_keys.items()}
        return dict(path=self.path,trust_pin=self.f.pin,policy_pin=self.pin,head=base["head"],
                    count=base["count"],writer_id=base["writer"],writer_nonce=base["nonce"],
                    writer_signature=base["signature"],audit_nonce=nonce,audit_signatures=sig,
                    publication_inputs=payload)

    def cp(self):
        return self.f.f.f.args(self.f.f.f.batch())

    def audit(self,head=mod.evidence.GENESIS,count=0):
        return mod.audit_independent_roles(self.path,self.f.pin,self.pin,head,count)

    def test_signed_roles_and_admission(self):
        self.enable()
        out=mod.record_independent_publication(**self.args(self.cp()))
        self.assertTrue(out["independent_audit_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertTrue(self.audit(out["evidence_head_sha256"],1)["independent_role_policy_valid"])

    def test_cross_role_key_and_org_collision(self):
        for field in ("keys","organizations"):
            p=copy.deepcopy(self.policy)
            p["roles"]["auditor"][field]["audit-a"]=p["roles"]["governance"][field]["govern-a"]
            self.assertFalse(self.enroll(p)["independent_role_policy_valid"])
        self.enable()

    def test_forged_governance_and_pin_denied(self):
        sig={k:"0"*128 for k in self.gov}
        self.assertFalse(mod.enroll_independent_roles(self.path,self.f.pin,self.policy,self.pin,sig)[
            "independent_role_policy_valid"])

    def test_legacy_v61_writer_and_rotation_denied(self):
        self.enable()
        cp=self.cp()
        self.assertFalse(mod.writer.record_managed_publication(**self.f.pub(cp))["writer_admission_recorded"])
        with sqlite3.connect(self.path) as conn:
            conn.create_function("palaco_v61_admitted",0,lambda:1)
            with self.assertRaises(sqlite3.Error):
                conn.execute("INSERT INTO writer_trust VALUES (2,?,?)",(b"{}","f"*64))
        self.assertTrue(self.audit()["independent_role_policy_valid"])

    def test_audit_signature_and_binding_denied(self):
        self.enable()
        args=self.args(self.cp())
        for changes in ({"audit_nonce":"f"*64},{"policy_pin":"f"*64},
                        {"audit_signatures":{"audit-a":"0"*128,"audit-b":"0"*128}},
                        {"audit_signatures":{"audit-a":args["audit_signatures"]["audit-a"]}}):
            self.assertFalse(mod.record_independent_publication(**dict(args,**changes))["independent_audit_recorded"])

    def test_same_writer_and_audit_nonce_denied(self):
        self.enable()
        args=self.args(self.cp(),nonce="c"*64)
        self.assertFalse(mod.record_independent_publication(**args)["independent_audit_recorded"])

    def test_valid_but_unapproved_archive_roster_denied(self):
        p=copy.deepcopy(self.policy)
        p["roles"]["archive"]=self.roster({x:Ed25519PrivateKey.generate() for x in ("other-a","other-b")})
        self.assertTrue(self.enroll(p)["independent_role_policy_valid"])
        self.pin=mod._policy_pin(p)
        self.assertFalse(mod.record_independent_publication(**self.args(self.cp()))["independent_audit_recorded"])

    def test_gate_tampering_detected(self):
        self.enable()
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER v62_role_audit_insert")
        self.assertFalse(self.audit()["independent_role_policy_valid"])

    def test_independent_incident_freezes_publication(self):
        self.enable()
        left=self.cp()
        other=self.f.f.f.f.db+".rival"
        right=self.f.f.f.args(self.f.f.f.batch(path=other),path=other)
        event=mod.writer.incident_event(self.path,left,right)
        claim=mod.writer._claim("writer-a","b"*64,self.f.pin,self.f.pin,1,mod.evidence.GENESIS,0,event)
        sig=self.f.private["writer-a"].sign(mod.writer.DOMAIN+mod.registry._canonical(claim)).hex()
        raw=mod.registry._canonical(mod._audit_claim(self.pin,claim,sig,"c"*64))
        audit={k:v.sign(mod.AUDIT_DOMAIN+raw).hex() for k,v in self.audit_keys.items()}
        out=mod.record_independent_incident(self.path,self.f.pin,self.pin,mod.evidence.GENESIS,0,
                                            "writer-a","b"*64,sig,"c"*64,audit,left,right)
        self.assertTrue(out["split_view_incident_recorded"],out["reason"])
        self.assertEqual(self.audit(out["evidence_head_sha256"],1)["frozen_journal_ids"],["journal-one"])
        args=self.args(left,head=out["evidence_head_sha256"],count=1,nonce="d"*64)
        self.assertFalse(mod.record_independent_publication(**args)["independent_audit_recorded"])


if __name__=="__main__":
    unittest.main()
