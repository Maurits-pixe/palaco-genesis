"""v10.2 resource supervisor, actual v9.9 seals and abrupt process recovery."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("assurance_v102","tools/constitutional_full_chain_assurance.py")
fixture=load("root_fixture_v99","tests/test_rfc3161_federation_recursive_root.py")


class AssuranceTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecursiveTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.root=fixture.mod
        self.f.children=[self.f.node([self.f.children[0]],"assurance-branch",True),self.f.children[1]]

    def descriptor(self):
        raw=json.dumps(self.f.inputs(),sort_keys=True,separators=(",",":")).encode()
        return raw,hashlib.sha256(raw).hexdigest()

    def audit(self,pin):
        raw,digest=self.descriptor()
        # Real v9.9 signed root replay, with inherited controlled upstream captures.
        with patch.object(mod,"_load",return_value=self.root):
            return mod._audit(raw,digest,pin)

    def test_real_recursive_seal_replay(self):
        out=self.f.start()
        report=self.audit(out["root_sha256"])
        self.assertTrue(report["replay_valid"],report["reason"])
        self.assertEqual(report["registered_count"],2)
        self.assertEqual(report["covered_shard_count"],2)
        self.assertFalse(report["full_namespace_receipts_verified"])
        self.assertFalse(report["external_trust_proven"])
        self.assertFalse(report["authorization_granted"])

    def test_wrong_root_pin_and_missing_source(self):
        out=self.f.start()
        self.assertFalse(self.audit("f"*64)["replay_valid"])
        Path(self.f.children[0]["path"]).unlink()
        self.assertFalse(self.audit(out["root_sha256"])["replay_valid"])

    def test_descriptor_digest_and_duplicate_keys(self):
        raw,digest=self.descriptor()
        with self.assertRaises(ValueError):
            mod._descriptor(raw+b" ","f"*64,"a"*64)
        bad=b'{"path":"first","path":"second"}'
        with self.assertRaises(ValueError):
            mod._descriptor(bad,hashlib.sha256(bad).hexdigest(),"a"*64)
        with self.assertRaises(ValueError):
            mod._decode(b'{"a":NaN}')

    def test_resource_budget_and_oversize_denied(self):
        raw,digest=self.descriptor()
        for seconds,mem in ((0,1024),(901,1024),(True,1024),(10,127),(10,4097)):
            self.assertFalse(mod.run_replay(raw,digest,"a"*64,seconds,mem)["replay_valid"])
        bad=b"x"*(mod.MAX_DESCRIPTOR+1)
        self.assertFalse(mod.run_replay(bad,hashlib.sha256(bad).hexdigest(),"a"*64)["replay_valid"])

    def test_worker_actual_invalid_descriptor(self):
        raw=b'{"unexpected":true}'
        out=mod.run_replay(raw,hashlib.sha256(raw).hexdigest(),"a"*64,10,256)
        self.assertFalse(out["replay_valid"])
        self.assertEqual(out.get("worker_exit_code"),1)

    def test_supervisor_timeout_fail_closed(self):
        raw,digest=self.descriptor()
        with patch.object(mod.subprocess,"run",side_effect=subprocess.TimeoutExpired("worker",1)):
            out=mod.run_replay(raw,digest,"a"*64,1,256)
        self.assertFalse(out["replay_valid"])
        self.assertEqual(out["reason"],"worker wall-clock limit reached")
        self.assertFalse(out["authorization_granted"])

    def interrupted(self,commit):
        a=self.f.args()
        p=self.root.prepare_recursive_root(**{k:v for k,v in a.items() if k!="signatures"})
        self.assertTrue(p["recursive_root_prepared"],p["reason"])
        raw=self.root.registry._canonical({"claim":p["claim"],"signatures":a["signatures"]})
        digest=hashlib.sha256(self.root.DOMAIN+raw).hexdigest()
        payload=json.dumps({"path":self.f.path,"table":self.root.TABLE,"fences":list(self.root.FENCES.values()),
                            "raw":raw.hex(),"digest":digest,"commit":commit}).encode()
        # Test-only fixed child: write the exact signed envelope and terminate without close.
        code=("import json,os,sqlite3,sys\n"
              "p=json.load(sys.stdin)\n"
              "c=sqlite3.connect(p['path'],isolation_level=None)\n"
              "c.execute('PRAGMA synchronous=FULL')\n"
              "c.execute('BEGIN IMMEDIATE')\n"
              "c.execute(p['table'])\n"
              "c.execute('INSERT INTO recursive_evidence_root VALUES (1,?,?)',(bytes.fromhex(p['raw']),p['digest']))\n"
              "for sql in p['fences']: c.execute(sql)\n"
              "if p['commit']: c.execute('COMMIT')\n"
              "os._exit(73)\n")
        proc=subprocess.run([sys.executable,"-I","-c",code],input=payload,timeout=10)
        self.assertEqual(proc.returncode,73)
        return a,digest

    def test_crash_before_commit_retry_actual_root(self):
        a,pin=self.interrupted(False)
        # Reopen normally to permit SQLite journal recovery.
        with sqlite3.connect(self.f.path) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone())
        self.assertFalse(self.audit(pin)["replay_valid"])
        out=self.root.record_recursive_root(**a)
        self.assertTrue(out["recursive_root_recorded"],out["reason"])
        self.assertEqual(out["root_sha256"],pin)
        self.assertTrue(self.audit(pin)["replay_valid"])

    def test_crash_after_commit_audit_no_overwrite(self):
        a,pin=self.interrupted(True)
        self.assertTrue(self.audit(pin)["replay_valid"])
        self.assertFalse(self.root.record_recursive_root(**a)["recursive_root_recorded"])
        self.assertTrue(self.audit(pin)["replay_valid"])


if __name__=="__main__":
    unittest.main()
