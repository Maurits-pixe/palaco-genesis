"""v17.4 real dual-signed publication and SQLite reconciliation tests."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_mixed_publication_v174 as publication
import test_witness_publication_archive_receipt_attestation_mixed_registry_v173 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class PublicationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.MixedRegistryTests(methodName="test_freeze_and_commit")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare()
        self.f = f
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "publication.sqlite"
        publication.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.args = dict(f.args, root=f.before, root_pin=digest(f.before),
                         publication_id="d"*64, publishers=self.roster)
        self.args["local"] = self.args.pop("path")
        self.args["path"] = self.path

    def publish(self, **changes):
        args = dict(self.args, keys=self.keys, prior_generation=1, prior_receipt_pin=ZERO,
                    checkpoint=self.f.after, checkpoint_pin=digest(self.f.after))
        args.update(changes)
        return publication.publish(**args)

    def reconcile(self, cp=None, generation=1, pin=ZERO, **changes):
        cp = self.f.before if cp is None else cp
        args = dict(self.args, external_generation=generation, external_receipt_pin=pin,
                    checkpoint=cp, checkpoint_pin=digest(cp))
        args.update(changes)
        return publication.reconcile(**args)

    def test_root_matches(self):
        self.assertEqual(self.reconcile()["status"], "VERIFIED_MATCHING_PUBLICATION")

    def test_uncommitted_candidate_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_pending_then_published(self):
        self.f.append()
        self.assertEqual(self.reconcile(self.f.after)["status"], "LOCAL_HISTORY_AWAITS_PUBLICATION")
        result = self.publish()
        observed = self.reconcile(self.f.after, 2, result["receipt_digest"])
        self.assertEqual(observed["status"], "VERIFIED_MATCHING_PUBLICATION")
        self.assertEqual(observed["receipt"], result["receipt"])
        self.assertEqual(observed["authorization"], "DENY")

    def test_stale_external_pin_denied(self):
        self.f.append()
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.reconcile(self.f.after)

    def test_duplicate_publication_denied(self):
        self.f.append()
        self.publish()
        with self.assertRaises(EvidenceRejected):
            self.publish()

    def test_concurrent_publication_one_wins(self):
        self.f.append()
        def write():
            try:
                self.publish()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: write(), range(2))), [False, True])

    def test_role_overlap_denied(self):
        self.f.append()
        keys = (self.f.f.new[1], self.keys[0])
        roster = {public_id(k.public_key()): k.public_key() for k in keys}
        with self.assertRaises(EvidenceRejected):
            self.publish(keys=keys, publishers=roster)

    def test_same_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.publish(path=self.args["local"])

    def test_forged_receipt_denied(self):
        self.f.append()
        result = self.publish()
        doc = json.loads(result["receipt"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE publications SET receipt=?,receipt_digest=?", (raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.reconcile(self.f.after, 2, digest(raw))

    def test_wrong_publication_id_denied(self):
        self.f.append()
        result = self.publish()
        with self.assertRaises(EvidenceRejected):
            self.reconcile(self.f.after, 2, result["receipt_digest"], publication_id="e"*64)

    def test_read_only(self):
        self.f.append()
        result = self.publish()
        before = self.path.read_bytes()
        local = self.args["local"].read_bytes()
        self.reconcile(self.f.after, 2, result["receipt_digest"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.args["local"].read_bytes(), local)

    def test_external_ahead_quarantined(self):
        self.f.append()
        result = self.publish()
        with sqlite3.connect(self.args["local"]) as con:
            con.execute("DELETE FROM mixed_events")
        self.assertEqual(self.reconcile(self.f.before, 2, result["receipt_digest"])["status"],
                         "QUARANTINE_EXTERNAL_PUBLICATION_AHEAD")

    def test_fork_quarantined(self):
        self.f.append()
        result = self.publish()
        f = self.f.f
        raw = f.sign(nonce="e"*64)
        with sqlite3.connect(self.args["local"]) as con:
            con.execute("DELETE FROM mixed_events")
        cp = self.f.checkpoint((raw,), 2, digest(raw))
        self.f.append(next_checkpoint=cp, next_pin=digest(cp), event=raw, event_pin=digest(raw))
        self.assertEqual(self.reconcile(cp, 2, result["receipt_digest"])["status"],
                         "QUARANTINE_CONFLICTING_GOVERNANCE_HISTORIES")

    def test_post_insert_failure_rolls_back(self):
        self.f.append()
        real = publication._replay
        def fail(*args):
            if args[-2] == 2:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(publication, "_replay", side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.publish()
        self.assertEqual(self.reconcile(self.f.after)["status"], "LOCAL_HISTORY_AWAITS_PUBLICATION")

    def test_second_publication(self):
        self.f.append()
        first = self.publish()
        raw = self.f.f.endpoint_event(self.f.f.new)
        cp = self.f.checkpoint((self.f.f.rotation, raw), 3, digest(raw))
        self.f.append(prior_checkpoint=self.f.after, prior_pin=digest(self.f.after),
                      next_checkpoint=cp, next_pin=digest(cp), event=raw, event_pin=digest(raw))
        result = self.publish(prior_generation=2, prior_receipt_pin=first["receipt_digest"],
                              checkpoint=cp, checkpoint_pin=digest(cp))
        self.assertEqual(self.reconcile(cp, 3, result["receipt_digest"])["status"],
                         "VERIFIED_MATCHING_PUBLICATION")
