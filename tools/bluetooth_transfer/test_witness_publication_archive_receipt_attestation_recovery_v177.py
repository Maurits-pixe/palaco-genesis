"""v17.7 real history recovery with persistent quarantine."""
import json
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_recovery_v177 as recovery
import test_witness_publication_archive_receipt_attestation_evidence_vault_v176 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import digest, ZERO
from verify_scm_ci_incident import EvidenceRejected


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.EvidenceVaultTests(methodName="test_real_archive_replay")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        result = f.append()
        self.archive = dict(f.args, head=result["head"], count=1)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.nonce = "f"*64

    def restore(self):
        mixed = self.f.f.f.f
        mixed.append()
        self.f.f.source.update(checkpoint=mixed.after, checkpoint_pin=digest(mixed.after))

    def sign(self, **changes):
        args = dict(archive=self.archive, keys=self.keys, nonce=self.nonce)
        args.update(changes)
        return recovery.sign(**args)

    def verify(self, raw, **changes):
        args = dict(raw=raw, independent_pin=digest(raw), archive=self.archive,
                    reviewers=self.roster, nonce=self.nonce)
        args.update(changes)
        return recovery.verify(**args)

    def test_real_recovery_retains_quarantine(self):
        self.restore()
        result = self.verify(self.sign())
        self.assertTrue(result["quarantine"])
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(result["generation"], 2)

    def test_unrecovered_incident_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_wrong_nonce_denied(self):
        self.restore()
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw, nonce="e"*64)

    def test_wrong_pin_denied(self):
        self.restore()
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw, independent_pin=ZERO)

    def test_quarantine_release_mutation_denied(self):
        self.restore()
        doc = json.loads(self.sign())
        doc["quarantine"] = False
        with self.assertRaises(EvidenceRejected):
            self.verify(serialize(doc))

    def test_forged_signature_denied(self):
        self.restore()
        doc = json.loads(self.sign())
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(serialize(doc))

    def test_duplicate_reviewers_denied(self):
        self.restore()
        with self.assertRaises(EvidenceRejected):
            self.sign(keys=(self.keys[0],)*2)

    def test_custodian_reuse_denied(self):
        self.restore()
        with self.assertRaises(EvidenceRejected):
            self.sign(keys=(self.f.keys[0], self.keys[0]))

    def test_historical_governor_reuse_denied(self):
        self.restore()
        with self.assertRaises(EvidenceRejected):
            self.sign(keys=(self.f.f.f.f.f.new[1], self.keys[0]))

    def test_incomplete_archive_denied(self):
        self.restore()
        with sqlite3.connect(self.f.path) as con:
            con.execute("DELETE FROM evidence")
        with self.assertRaises(EvidenceRejected):
            self.sign(archive=dict(self.archive, count=0, head=ZERO))

    def test_current_rollback_denied(self):
        source = self.f.f.source
        with sqlite3.connect(source["path"]) as con:
            con.execute("DELETE FROM publications")
        source.update(external_generation=1, external_receipt_pin=ZERO)
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_read_only(self):
        self.restore()
        paths = (self.f.path, self.f.f.path, self.f.f.source["path"], self.f.f.source["local"])
        before = [path.read_bytes() for path in paths]
        self.verify(self.sign())
        self.assertEqual([path.read_bytes() for path in paths], before)
