"""v10.0 baseline verifier: inventory, exact workflow and coverage arithmetic."""
import hashlib
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("foundation_v100",ROOT/"tools/verify_constitutional_evidence_foundation.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class FoundationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/"file.txt"
        self.path.write_bytes(b"PALACO\n")
        self.entry={"path":"file.txt","mode":"100644","size":7,
                    "git_blob_sha1":hashlib.sha1(b"blob 7\0PALACO\n").hexdigest()}

    def test_exact_blob_bytes(self):
        self.assertEqual(mod._bytes(self.root,self.entry),b"PALACO\n")

    def test_same_size_tampering(self):
        self.path.write_bytes(b"PALACX\n")
        with self.assertRaises(ValueError):
            mod._bytes(self.root,self.entry)

    def test_path_escape_and_symlink(self):
        for path in ("../escape","/absolute","a//b","a/./b","a\\b"):
            with self.assertRaises(ValueError):
                mod._path(self.root,path)
        (self.root/"alias").symlink_to(self.path)
        with self.assertRaises(ValueError):
            mod._path(self.root,"alias")

    def test_executable_mode_denied(self):
        self.path.chmod(0o755)
        with self.assertRaises(ValueError):
            mod._bytes(self.root,self.entry)

    def test_git_tree_matches_regular_file(self):
        def git(*args):
            subprocess.run(["git","-C",str(self.root),*args],check=True,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        git("init","-q")
        git("add","file.txt")
        git("-c","user.name=fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
        self.assertEqual(mod._tree(self.root,"HEAD"),[self.entry])

    def test_workflow_exact_extension(self):
        previous=('      - "'+mod.WORKFLOW+'"\n'
                  "              python -m unittest discover -s tests -p 'test_existing.py' -v\n"
                  "    steps:\n      - uses: actions/checkout@v4\n"
                  "        with:\n          persist-credentials: false\n")
        out=mod._expected_workflow(previous)
        self.assertEqual(len(mod._commands(out)),2)
        self.assertIn("fetch-depth: 2",out)
        self.assertIn(mod.BASE_COMMIT,out)
        for p in mod.ADDITIONS:
            self.assertIn('      - "'+p+'"',out)
        with self.assertRaises(ValueError):
            mod._expected_workflow(previous+previous)

    def test_wrong_external_anchor_denied(self):
        with self.assertRaises(ValueError):
            mod.verify(self.root,"0"*40,mod.BASE_TREE)

    def test_full_address_partition_arithmetic_not_crypto(self):
        plan=mod.scale_plan()
        self.assertEqual(plan["addresses"],22220)
        self.assertEqual(plan["shards"],1389)
        self.assertEqual(plan["last_shard_size"],12)
        self.assertEqual(plan["fanout_8_levels"],[1389,174,22,3,1])
        self.assertFalse(plan["cryptographic_scale_test_passed"])


if __name__=="__main__":
    unittest.main()
