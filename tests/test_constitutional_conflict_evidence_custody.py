"""v11.1 complete signed v11.0 conflict history, restored from two archives."""
import importlib.util
import shutil
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

mod=load("custody_v111","tools/constitutional_conflict_evidence_custody.py")
fixture=load("continuity_fixture_v110","tests/test_constitutional_recovery_conflict_continuity.py")


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ContinuityTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.f.divergent()
        self.f.append()
        self.config=self.f.current()
        self.private,self.roster=fixture.fixture.fixture.fixture.roster("archive-custodian")
        self.pin=mod.succession._pin(self.roster)
        self.nonce="7"*64
        root=self.f.f.root
        a,b=root/"custody-a",root/"custody-b"
        a.mkdir()
        b.mkdir()
        self.primary,self.replica=str(a/"evidence.bin"),str(b/"evidence.bin")

    def args(self):
        p=mod.prepare_custody(self.config,self.roster,self.pin,self.nonce)
        self.assertTrue(p["custody_prepared"],p["reason"])
        sig=fixture.fixture.fixture.fixture.sign(self.private,mod.CLAIM_DOMAIN,p["claim"])
        return dict(primary=self.primary,replica=self.replica,config=self.config,
                    custodians=self.roster,custody_pin=self.pin,nonce=self.nonce,signatures=sig)

    def record(self):
        a=self.args()
        out=mod.record_custody(**a)
        self.assertTrue(out["custody_recorded"],out["reason"])
        c=out["claim"]
        self.assertTrue(c["historical_conflict_recorded"])
        return dict(primary=self.primary,replica=self.replica,expected_archive_pin=c["archive_sha256"],
                    expected_head=self.config["head"],expected_count=self.config["count"],
                    custodians=self.roster,custody_pin=self.pin,nonce=self.nonce,signatures=a["signatures"])

    def test_complete_replay_after_source_loss(self):
        a=self.record()
        paths=set()
        def remember(p):
            paths.add(p)
            return p
        mod._map_paths(self.config,remember)
        for p in paths:
            Path(p).unlink()
        out=mod.audit_custody(**a)
        self.assertTrue(out["historical_replay_valid"],out["reason"])
        self.assertTrue(out["claim"]["historical_conflict_recorded"])
        self.assertFalse(out["authorization_granted"])

    def test_wrong_external_pin(self):
        a=self.record()
        self.assertFalse(mod.audit_custody(**dict(a,expected_archive_pin="f"*64))["archive_valid"])

    def test_wrong_external_head(self):
        a=self.record()
        self.assertFalse(mod.audit_custody(**dict(a,expected_head="f"*64))["archive_valid"])

    def test_wrong_external_count(self):
        a=self.record()
        self.assertFalse(mod.audit_custody(**dict(a,expected_count=2))["archive_valid"])

    def test_invalid_quorum_no_write(self):
        a=self.args()
        self.assertFalse(mod.record_custody(**dict(a,signatures={}))["custody_recorded"])
        self.assertFalse(Path(self.primary).exists())

    def test_tampered_copy(self):
        a=self.record()
        Path(self.replica).write_bytes(b"invalid")
        self.assertFalse(mod.audit_custody(**a)["archive_valid"])

    def test_missing_copy(self):
        a=self.record()
        Path(self.replica).unlink()
        self.assertFalse(mod.audit_custody(**a)["archive_valid"])

    def test_no_overwrite(self):
        a=self.args()
        self.assertTrue(mod.record_custody(**a)["custody_recorded"])
        self.assertFalse(mod.record_custody(**a)["custody_recorded"])

    def test_overlap_witnesses(self):
        self.assertFalse(mod.prepare_custody(self.config,self.config["witnesses"],
                         self.config["witness_pin"],self.nonce)["custody_prepared"])

    def test_same_location(self):
        a=self.args()
        self.assertFalse(mod.record_custody(**dict(a,replica=self.primary))["custody_recorded"])

    def test_active_sidecar(self):
        Path(self.config["path"]+"-wal").write_bytes(b"x")
        self.assertFalse(mod.prepare_custody(self.config,self.roster,self.pin,self.nonce)["custody_prepared"])

    def test_archive_capacity(self):
        with self.assertRaises(ValueError):
            mod._decode(b"x"*(mod.MAX_PACKAGE+1))


if __name__=="__main__":
    unittest.main()
