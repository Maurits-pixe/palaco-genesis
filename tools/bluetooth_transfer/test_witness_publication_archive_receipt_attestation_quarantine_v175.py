"""v17.5 real SQLite and dual-signed quarantine regressions."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_quarantine_v175 as quarantine
import test_witness_publication_archive_receipt_attestation_mixed_publication_v174 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.PublicationTests(methodName="test_external_ahead_quarantined")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        f.f.append()
        published = f.publish()
        self.source = dict(f.args, external_generation=2,
                           external_receipt_pin=published["receipt_digest"],
                           checkpoint=f.f.after, checkpoint_pin=digest(f.f.after))
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "quarantine.sqlite"
        quarantine.initialize(self.path)

    def rollback_local(self):
        with sqlite3.connect(self.source["local"]) as con:
            con.execute("DELETE FROM mixed_events")
        self.source.update(checkpoint=self.f.f.before, checkpoint_pin=digest(self.f.f.before))

    def append(self, **changes):
        args = dict(path=self.path, source=self.source, auditors=self.roster,
                    keys=self.keys, prior_head=ZERO, prior_count=0, nonce="a"*64)
        args.update(changes)
        return quarantine.append(**args)

    def inspect(self, head=ZERO, count=0):
        return quarantine.inspect(self.path, self.source, self.roster, head, count)

    def test_matching_history_not_quarantined(self):
        with self.assertRaises(EvidenceRejected):
            self.append()
        self.assertFalse(self.inspect()["quarantine"])

    def test_external_ahead_durable(self):
        self.rollback_local()
        result = self.append()
        observed = self.inspect(result["head"], 1)
        self.assertTrue(observed["quarantine"])
        self.assertEqual(observed["authorization"], "DENY")
        self.assertEqual(json.loads(result["record"])["classification"],
                         "QUARANTINE_EXTERNAL_PUBLICATION_AHEAD")

    def test_stale_anchor_denied(self):
        self.rollback_local()
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_duplicate_incident_new_nonce_denied(self):
        self.rollback_local()
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(prior_head=result["head"], prior_count=1, nonce="b"*64)
        self.assertEqual(self.inspect(result["head"], 1)["count"], 1)

    def test_concurrent_append_one_wins(self):
        self.rollback_local()
        def write():
            try:
                self.append()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:write(), range(2))), [False, True])

    def test_auditor_publisher_overlap_denied(self):
        self.rollback_local()
        keys = (self.f.keys[0], self.keys[0])
        roster = {public_id(k.public_key()): k.public_key() for k in keys}
        with self.assertRaises(EvidenceRejected):
            self.append(keys=keys, auditors=roster)

    def test_same_database_denied(self):
        self.rollback_local()
        with self.assertRaises(EvidenceRejected):
            self.append(path=self.source["local"])

    def test_forged_signature_denied(self):
        self.rollback_local()
        result = self.append()
        doc = json.loads(result["record"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE quarantine SET payload=?,record_digest=?", (raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(digest(raw), 1)

    def test_index_tamper_denied(self):
        self.rollback_local()
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE quarantine SET nonce=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["head"], 1)

    def test_post_insert_failure_rolls_back(self):
        self.rollback_local()
        real = quarantine._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(quarantine, "_replay", side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.inspect()["count"], 0)

    def test_matching_after_conflict_does_not_clear(self):
        self.rollback_local()
        result = self.append()
        self.f.f.append()
        self.source.update(checkpoint=self.f.f.after, checkpoint_pin=digest(self.f.f.after))
        self.assertTrue(self.inspect(result["head"], 1)["quarantine"])

    def test_read_only(self):
        self.rollback_local()
        result = self.append()
        before = self.path.read_bytes()
        self.inspect(result["head"], 1)
        self.assertEqual(self.path.read_bytes(), before)
