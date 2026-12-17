"""v10.3 pinned file capture, copy integrity and replay admission."""
import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("snapshot_v103",ROOT/"tools/constitutional_evidence_snapshot.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source=Path(tmp.name)
        self.db=self.source/"root.sqlite"
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY)")
            c.execute("INSERT INTO evidence VALUES (1)")
        self.root="a"*64
        self.descriptor={"path":"root.sqlite","children":[],"context":{},"witnesses":{},
                         "witness_pin":"b"*64,"nonce":"c"*64}
        self.write_descriptor()

    def write_descriptor(self):
        (self.source/"root.json").write_text(json.dumps(self.descriptor),encoding="utf-8")

    def manifest(self):
        files=[]
        for p in sorted(self.source.iterdir()):
            raw=p.read_bytes()
            files.append({"name":p.name,"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
        raw=json.dumps({"schema_version":"10.3.0","root_sha256":self.root,
                        "descriptor_sha256":files[0]["sha256"],"files":files}).encode()
        return raw,hashlib.sha256(raw).hexdigest()

    def call(self,args=None):
        raw,pin=self.manifest() if args is None else args
        return mod.run_snapshot(self.source,raw,pin,self.root,10,256)

    def report(self):
        return {"replay_valid":True,"descriptor_sha256":hashlib.sha256((self.source/"root.json").read_bytes()).hexdigest(),
                "root_sha256":self.root,"external_trust_proven":False,"authorization_granted":False,"release":"HOLD"}

    def test_exact_copy_and_cleanup(self):
        raw,pin=self.manifest()
        with mod.snapshot(self.source,mod._manifest(raw,pin)) as p:
            self.assertNotEqual(p,self.source)
            self.assertEqual((p/"root.sqlite").read_bytes(),self.db.read_bytes())
            self.assertEqual((p/"root.sqlite").stat().st_mode&0o777,0o400)
        self.assertFalse(p.exists())

    def test_manifest_pin_and_root_pin_denied(self):
        raw,pin=self.manifest()
        self.assertFalse(self.call((raw,"f"*64))["snapshot_replay_valid"])
        self.assertFalse(mod.run_snapshot(self.source,raw,pin,"f"*64)["snapshot_replay_valid"])

    def test_source_change_after_manifest_denied(self):
        args=self.manifest()
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE evidence SET id=2")
        self.assertFalse(self.call(args)["snapshot_integrity_valid"])

    def test_sidecar_and_extra_file_denied(self):
        args=self.manifest()
        for name in ("root.sqlite-wal","root.sqlite-journal","extra.txt"):
            p=self.source/name
            p.write_bytes(b"x")
            self.assertFalse(self.call(args)["snapshot_replay_valid"])
            p.unlink()

    def test_symlink_and_hardlink_denied(self):
        args=self.manifest()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        original=Path(tmp.name)/"other.sqlite"
        self.db.rename(original)
        self.db.symlink_to(original)
        self.assertFalse(self.call(args)["snapshot_integrity_valid"])
        self.db.unlink()
        os.link(original,self.db)
        self.assertFalse(self.call(args)["snapshot_integrity_valid"])

    def test_descriptor_path_escape_denied(self):
        for path in ("../root.sqlite","/tmp/root.sqlite","missing.sqlite"):
            self.descriptor["context"]={"journal_path":path}
            self.write_descriptor()
            self.assertFalse(self.call()["snapshot_replay_valid"])

    def test_post_replay_mutation_denied(self):
        def mutate(directory,m,seconds,memory):
            p=directory/"root.sqlite"
            p.chmod(0o600)
            with p.open("r+b") as f:
                f.seek(-1,2)
                b=f.read(1)
                f.seek(-1,2)
                f.write(bytes([b[0]^1]))
            return self.report()
        with patch.object(mod,"_replay",side_effect=mutate):
            self.assertFalse(self.call()["snapshot_replay_valid"])
        self.assertEqual(self.db.stat().st_mode&0o200,0o200)

    def test_supervisor_reports_only_verified_copy(self):
        def worker(command,**kw):
            self.assertNotEqual(Path(kw["cwd"]),self.source)
            self.assertEqual((Path(kw["cwd"])/"root.sqlite").read_bytes(),self.db.read_bytes())
            return subprocess.CompletedProcess(command,0,json.dumps(self.report()).encode(),b"")
        with patch.object(mod.subprocess,"run",side_effect=worker):
            out=self.call()
        self.assertTrue(out["snapshot_replay_valid"],out["reason"])
        self.assertTrue(out["snapshot_integrity_valid"])
        self.assertFalse(out["authorization_granted"])
        # Actual v10.2 subprocess must reject this deliberately incomplete proof.
        self.assertFalse(self.call()["snapshot_replay_valid"])


if __name__=="__main__":
    unittest.main()
