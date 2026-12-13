"""v19.4 genuine offline constitutional evidence export regressions."""
from io import BytesIO
import sqlite3
import unittest
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_export_v194 as dossier
import test_witness_publication_archive_receipt_attestation_constitutional_conflicts_v193 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


def keys():
    return tuple(Ed25519PrivateKey.generate() for _ in range(2))


def roster(pair):
    return {public_id(k.public_key()):k.public_key() for k in pair}


class DossierTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.ConflictTests(methodName="test_real_publication_ahead")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        f.rollback()
        self.incident = f.append()
        with sqlite3.connect(f.f.f.path) as con:
            con.executemany("INSERT INTO constitutional_finality VALUES (?,?,?,?,?)",f.saved)
        f.source.update(head=f.f.a["head"],count=f.f.a["count"])
        state = f.source["state"]
        self.export_keys,self.receive_keys = keys(),keys()
        self.trust = dict(policy={k:state["source"][k] for k in dossier.archive.POLICY},
            auditors=state["auditors"],reviewers=state["reviewers"],
            recovery_publishers=state["recovery_publishers"],
            recovery_publication_id=state["recovery_publication_id"],
            council=f.source["council"],witnesses=f.source["witnesses"],
            publishers=f.source["publishers"],publication_id=f.source["publication_id"],
            conflict_auditors=f.roster,exporters=roster(self.export_keys),recipients=roster(self.receive_keys))
        self.pins = dict(dossier.master._pins(state),finality_head=f.source["head"],
            finality_count=f.source["count"],finality_receipt_head=f.source["receipt_head"],
            finality_receipt_count=f.source["receipt_count"],conflict_head=self.incident["head"],
            conflict_count=self.incident["count"])
        self.nonce = "b"*64

    def create(self,**changes):
        a = dict(source=self.f.source,incident_path=self.f.path,trust=self.trust,pins=self.pins,
                 keys=self.export_keys,nonce=self.nonce)
        a.update(changes)
        return dossier.create(**a)

    def args(self,b,**changes):
        a = dict(raw=b["bundle"],bundle_pin=b["bundle_digest"],trust=self.trust,pins=self.pins,nonce=self.nonce)
        a.update(changes)
        return a

    def verify(self,b,**changes):
        return dossier.verify(**self.args(b,**changes))

    def test_real_offline_roundtrip(self):
        b = self.create()
        result = self.verify(b)
        self.assertEqual(result["authorization"],"DENY")
        self.assertEqual(set(result["conditions"].values()),{"OPEN"})
        self.assertEqual(len(result["conditions"]),7)

    def test_original_sources_not_required(self):
        b = self.create()
        for path in dossier._paths(self.f.source,self.f.path):
            path.unlink()
        self.assertTrue(self.verify(b)["quarantine"])

    def test_receipt_roundtrip(self):
        b = self.create()
        args = self.args(b)
        r = dossier.receive(**args,keys=self.receive_keys,receipt_nonce="c"*64)
        self.assertEqual(dossier.verify_receipt(**args,receipt=r["receipt"],
            receipt_pin=r["receipt_digest"],receipt_nonce="c"*64)["authorization"],"DENY")

    def test_wrong_bundle_pin_denied(self):
        b = self.create()
        with self.assertRaises(EvidenceRejected):
            self.verify(b,bundle_pin=ZERO)

    def test_wrong_expected_incident_anchor_denied(self):
        b = self.create()
        with self.assertRaises(EvidenceRejected):
            self.verify(b,pins=dict(self.pins,conflict_head="9"*64))

    def test_wrong_nonce_denied(self):
        b = self.create()
        with self.assertRaises(EvidenceRejected):
            self.verify(b,nonce="c"*64)

    def test_tampered_snapshot_denied_even_with_new_bundle_pin(self):
        b = self.create()
        out = BytesIO()
        with zipfile.ZipFile(BytesIO(b["bundle"])) as src,zipfile.ZipFile(out,"w") as dst:
            for n in src.namelist():
                dst.writestr(n,b"x" if n==dossier.NAMES[-1] else src.read(n))
        raw = out.getvalue()
        with self.assertRaises(EvidenceRejected):
            self.verify(b,raw=raw,bundle_pin=digest(raw))

    def test_unexpected_member_denied(self):
        b = self.create()
        out = BytesIO(b["bundle"])
        with zipfile.ZipFile(out,"a") as z:
            z.writestr("../escape",b"x")
        raw = out.getvalue()
        with self.assertRaises(EvidenceRejected):
            self.verify(b,raw=raw,bundle_pin=digest(raw))

    def test_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.create(trust=dict(self.trust,exporters=self.trust["recipients"]),keys=self.receive_keys)

    def test_wrong_recipient_keys_denied(self):
        b = self.create()
        with self.assertRaises(EvidenceRejected):
            dossier.receive(**self.args(b),keys=self.export_keys,receipt_nonce="c"*64)

    def test_wrong_receipt_pin_denied(self):
        b = self.create()
        args = self.args(b)
        r = dossier.receive(**args,keys=self.receive_keys,receipt_nonce="c"*64)
        with self.assertRaises(EvidenceRejected):
            dossier.verify_receipt(**args,receipt=r["receipt"],receipt_pin=ZERO,receipt_nonce="c"*64)

    def test_missing_conflict_record_denied(self):
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM constitutional_conflicts")
        with self.assertRaises(EvidenceRejected):
            self.create()

    def test_source_mismatch_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.create(source=dict(self.f.source,head="9"*64))
