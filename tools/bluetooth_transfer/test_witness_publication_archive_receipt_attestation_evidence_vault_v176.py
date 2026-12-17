"""v17.6 real signed historical snapshot replay regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_evidence_vault_v176 as vault
import test_witness_publication_archive_receipt_attestation_quarantine_v175 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class EvidenceVaultTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.QuarantineTests(methodName="test_external_ahead_durable")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.rollback_local()
        record = f.append()
        self.f = f
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "vault.sqlite"
        vault.initialize(self.path)
        self.args = dict(path=self.path, quarantine_path=f.path, source=f.source,
                         auditors=f.roster, custodians=self.roster,
                         quarantine_head=record["head"], quarantine_count=1)

    def append(self, **changes):
        args = dict(self.args, keys=self.keys, prior_head=ZERO, prior_count=0)
        args.update(changes)
        return vault.append(**args)

    def inspect(self, head=ZERO, count=0, **changes):
        args = dict(self.args, head=head, count=count)
        args.update(changes)
        return vault.inspect(**args)

    def test_real_archive_replay(self):
        result = self.append()
        verified = self.inspect(result["head"], 1)
        self.assertTrue(verified["complete"])
        self.assertTrue(verified["quarantine"])
        self.assertEqual(verified["authorization"], "DENY")

    def test_missing_archive_not_complete(self):
        result = self.inspect()
        self.assertFalse(result["complete"])
        self.assertTrue(result["quarantine"])

    def test_historical_replay_after_live_recovery(self):
        result = self.append()
        self.f.f.f.append()
        self.f.source.update(checkpoint=self.f.f.f.after,
                             checkpoint_pin=digest(self.f.f.f.after))
        self.assertTrue(self.inspect(result["head"], 1)["complete"])

    def test_changed_live_sources_cannot_be_archived_as_original(self):
        self.f.f.f.append()
        with self.assertRaises(EvidenceRejected):
            self.append()
        self.assertEqual(self.inspect()["count"], 0)

    def test_snapshot_replacement_denied(self):
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE evidence SET local_snapshot=publication_snapshot")
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["head"], 1)

    def test_deleted_evidence_denied(self):
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM evidence")
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["head"], 1)

    def test_forged_custody_signature(self):
        result = self.append()
        doc = json.loads(result["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE evidence SET payload=?,record_digest=?", (raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(digest(raw), 1)

    def test_auditor_custodian_overlap(self):
        keys = (self.f.keys[0], self.keys[0])
        roster = {public_id(k.public_key()): k.public_key() for k in keys}
        with self.assertRaises(EvidenceRejected):
            self.append(keys=keys, custodians=roster)

    def test_wrong_quarantine_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.append(quarantine_head="f"*64)

    def test_stale_vault_anchor(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_duplicate_archive_denied(self):
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(prior_head=result["head"], prior_count=1)

    def test_post_insert_failure_rolls_back(self):
        real = vault._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected")
            return real(*args)
        with patch.object(vault, "_replay", side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.inspect()["count"], 0)

    def test_read_only(self):
        result = self.append()
        before = self.path.read_bytes()
        self.inspect(result["head"], 1)
        self.assertEqual(self.path.read_bytes(), before)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.f.path)
