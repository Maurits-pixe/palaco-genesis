"""v19.0 genuine five-store constitutional checkpoint regressions."""
import json
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_checkpoint_v190 as checkpoint
import test_witness_publication_archive_receipt_attestation_recovery_publication_v189 as fixtures
from witness_continuity_v63 import public_id,serialize
from witness_handoff_lineage_v79 import ZERO,digest
from verify_scm_ci_incident import EvidenceRejected


class ConstitutionalTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.RecoveryPublicationTests(methodName="test_real_publication_retains_quarantine")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.receipt = f.publish()
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}
        self.state = dict(source=dict(f.f.f.source),incident_path=f.common["incident_path"],
            recovery_path=f.common["local"],recovery_publication_path=f.path,
            auditors=f.common["auditors"],reviewers=f.common["reviewers"],
            recovery_publishers=f.common["publishers"],recovery_publication_id=f.common["publication_id"],
            archive_head=f.common["archive_head"],archive_count=f.common["archive_count"],
            recovery_head=f.a["head"],recovery_count=f.a["count"],
            recovery_receipt_head=self.receipt["receipt_head"],recovery_receipt_count=self.receipt["receipt_count"])

    def sign(self,**changes):
        args = dict(state=self.state,council=self.roster,keys=self.keys)
        args.update(changes)
        return checkpoint.sign(**args)

    def verify(self,a,**changes):
        args = dict(state=self.state,council=self.roster,checkpoint=a["checkpoint"],
                    checkpoint_pin=a["checkpoint_digest"])
        args.update(changes)
        return checkpoint.inspect(**args)

    def advance(self):
        self.f.f.advance()
        b = self.f.f.append(self.f.a,nonce="c"*64)
        receipt = self.f.publish(b,self.receipt)
        self.state.update(source=dict(self.f.f.f.source),recovery_head=b["head"],
            recovery_count=b["count"],recovery_receipt_head=receipt["receipt_head"],
            recovery_receipt_count=receipt["receipt_count"])

    def test_real_consolidation(self):
        a = self.sign()
        result = self.verify(a)
        self.assertEqual(len(result["anchors"]),12)
        self.assertTrue(result["quarantine"])
        self.assertEqual(result["authorization"],"DENY")

    def test_successor(self):
        a = self.sign()
        self.advance()
        prior = (a["checkpoint"],a["checkpoint_digest"])
        b = self.sign(previous=prior)
        self.assertEqual(self.verify(b,previous=prior)["sequence"],2)

    def test_same_state_denied(self):
        a = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.sign(previous=(a["checkpoint"],a["checkpoint_digest"]))

    def test_wrong_checkpoint_pin(self):
        a = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(a,checkpoint_pin=ZERO)

    def test_wrong_previous_pin(self):
        a = self.sign()
        self.advance()
        with self.assertRaises(EvidenceRejected):
            self.sign(previous=(a["checkpoint"],ZERO))

    def test_forged_signature(self):
        a = self.sign()
        doc = json.loads(a["checkpoint"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(dict(checkpoint=raw,checkpoint_digest=digest(raw)))

    def test_role_overlap(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(council=self.f.roster,keys=self.f.keys)

    def test_alias_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(state=dict(self.state,recovery_path=self.state["incident_path"]))

    def test_incident_deletion_denied(self):
        with sqlite3.connect(self.state["incident_path"]) as con:
            con.execute("DELETE FROM incidents")
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_recovery_deletion_denied(self):
        with sqlite3.connect(self.state["recovery_path"]) as con:
            con.execute("DELETE FROM recovery_attestations")
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_recovery_publication_missing_denied(self):
        with sqlite3.connect(self.state["recovery_publication_path"]) as con:
            con.execute("DELETE FROM recovery_publications")
        with self.assertRaises(EvidenceRejected):
            self.sign(state=dict(self.state,recovery_receipt_head=ZERO,recovery_receipt_count=0))

    def test_progress_rollback_denied(self):
        source = self.state["source"]
        with sqlite3.connect(source["local"]) as con:
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")
        with self.assertRaises(EvidenceRejected):
            self.sign(state=dict(self.state,source=dict(source,progress_head=ZERO,progress_count=0)))

    def test_matching_rollback_still_denied(self):
        source = self.state["source"]
        with sqlite3.connect(source["local"]) as con:
            con.execute("DELETE FROM reserved_segments")
            con.execute("DELETE FROM progress_deltas")
        with sqlite3.connect(source["path"]) as con:
            con.execute("DELETE FROM progress_publications")
        with self.assertRaises(EvidenceRejected):
            self.sign(state=dict(self.state,source=dict(source,progress_head=ZERO,progress_count=0,
                                                      receipt_head=ZERO,receipt_count=0)))

    def test_read_only(self):
        paths = (self.state["source"]["local"],self.state["source"]["path"],
                 self.state["incident_path"],self.state["recovery_path"],self.state["recovery_publication_path"])
        before = tuple(p.read_bytes() for p in paths)
        self.verify(self.sign())
        self.assertEqual(tuple(p.read_bytes() for p in paths),before)
