"""v10.4 actual signed custody, SQLite archive, bounded restore; controlled replay."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("vault_v104",ROOT/"tools/constitutional_evidence_vault.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/"source"
        self.source.mkdir()
        self.path=self.root/"vault.sqlite"
        self.db=self.source/"root.sqlite"
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY, payload BLOB)")
            c.execute("INSERT INTO evidence VALUES (1,zeroblob(1100000))")
        self.root_pin="a"*64
        d={"path":"root.sqlite","children":[],"context":{},"witnesses":{},
           "witness_pin":"b"*64,"nonce":"c"*64}
        (self.source/"root.json").write_text(json.dumps(d),encoding="utf-8")
        files=[{"name":p.name,"size":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
               for p in sorted(self.source.iterdir())]
        self.raw=json.dumps({"schema_version":"10.3.0","root_sha256":self.root_pin,
                             "descriptor_sha256":files[0]["sha256"],"files":files}).encode()
        self.manifest_pin=hashlib.sha256(self.raw).hexdigest()
        self.private={k:Ed25519PrivateKey.generate() for k in ("custodian-a","custodian-b")}
        self.roster={"keys":{k:v.public_key().public_bytes_raw().hex() for k,v in self.private.items()},
                     "organizations":{"custodian-a":"org-a","custodian-b":"org-b"}}
        self.roster_pin=mod._digest(mod.ROSTER_DOMAIN,self.roster)

    def inputs(self):
        return dict(manifest_pin=self.manifest_pin,root_pin=self.root_pin,generation=1,previous=mod.GENESIS,
                    roster=self.roster,roster_pin=self.roster_pin,nonce="d"*64)

    def args(self):
        a=dict(self.inputs(),source=self.source,manifest_raw=self.raw)
        p=mod.prepare_custody(**a)
        self.assertTrue(p["custody_prepared"],p["reason"])
        a["signatures"]={k:v.sign(mod.CLAIM_DOMAIN+mod._canonical(p["claim"])).hex() for k,v in self.private.items()}
        return dict(a,path=self.path)

    def start(self):
        out=mod.record_vault(**self.args())
        self.assertTrue(out["vault_recorded"],out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["external_custody_independence_proven"])
        return out["vault_sha256"]

    def audit(self,seal,**changes):
        return mod.audit_vault(**dict(self.inputs(),path=self.path,expected_seal=seal,**changes))

    def test_exact_multichunk_vault_and_audit(self):
        seal=self.start()
        self.assertTrue(self.audit(seal)["vault_integrity_valid"])
        with sqlite3.connect(self.path) as c:
            self.assertGreater(c.execute("SELECT count(*) FROM vault_chunks").fetchone()[0],2)

    def test_restore_without_original_sources(self):
        seal=self.start()
        expected={p.name:p.read_bytes() for p in self.source.iterdir()}
        for p in self.source.iterdir():
            p.unlink()
        self.source.rmdir()
        def verify(directory,raw,manifest_pin,root_pin,seconds,memory):
            self.assertEqual({p.name:p.read_bytes() for p in directory.iterdir()},expected)
            return {"snapshot_replay_valid":True,"snapshot_integrity_valid":True,
                    "manifest_sha256":manifest_pin,"authorization_granted":False,"release":"HOLD"}
        with patch.object(mod.snapshot,"run_snapshot",side_effect=verify):
            out=mod.replay_vault(**dict(self.inputs(),path=self.path,expected_seal=seal))
        self.assertTrue(out["vault_replay_valid"],out["reason"])
        # Real replay refuses the incomplete fixture descriptor.
        self.assertFalse(mod.replay_vault(**dict(self.inputs(),path=self.path,expected_seal=seal))["vault_replay_valid"])

    def test_independent_seal_and_generation(self):
        seal=self.start()
        self.assertFalse(self.audit("f"*64)["vault_integrity_valid"])
        a=self.inputs()
        a.update(generation=2,previous="e"*64)
        self.assertFalse(mod.audit_vault(**dict(a,path=self.path,expected_seal=seal))["vault_integrity_valid"])

    def test_signature_failure_and_retry(self):
        a=self.args()
        self.assertFalse(mod.record_vault(**dict(a,signatures={}))["vault_recorded"])
        self.assertTrue(mod.record_vault(**a)["vault_recorded"])

    def test_roster_role_collision_denied(self):
        a=dict(self.inputs(),source=self.source,manifest_raw=self.raw)
        self.roster["organizations"]["custodian-b"]="org-a"
        a["roster_pin"]=mod._digest(mod.ROSTER_DOMAIN,self.roster)
        self.assertFalse(mod.prepare_custody(**a)["custody_prepared"])

    def test_source_mutation_and_path_alias(self):
        a=self.args()
        self.assertFalse(mod.record_vault(**dict(a,path=self.db))["vault_recorded"])
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE evidence SET id=2")
        self.assertFalse(mod.record_vault(**a)["vault_recorded"])

    def test_no_overwrite_and_fences(self):
        a=self.args()
        seal=mod.record_vault(**a)["vault_sha256"]
        self.assertFalse(mod.record_vault(**a)["vault_recorded"])
        with sqlite3.connect(self.path) as c:
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("DELETE FROM vault_chunks")
            c.execute("DROP TRIGGER vault_chunks_update")
        self.assertFalse(self.audit(seal)["vault_integrity_valid"])

    def test_corrupt_chunk_even_with_restored_schema(self):
        seal=self.start()
        with sqlite3.connect(self.path) as c:
            c.execute("DROP TRIGGER vault_chunks_update")
            c.execute("UPDATE vault_chunks SET raw=zeroblob(length(raw)) WHERE name='root.sqlite' AND part=0")
            c.execute(mod.FENCES["vault_chunks_update"])
        self.assertFalse(self.audit(seal)["vault_integrity_valid"])


if __name__=="__main__":
    unittest.main()
