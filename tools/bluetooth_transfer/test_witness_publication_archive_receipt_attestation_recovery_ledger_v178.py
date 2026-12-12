"""v17.8 real recovery ledger and historical continuity regressions."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_recovery_ledger_v178 as ledger
import test_witness_publication_archive_receipt_attestation_recovery_v177 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class RecoveryLedgerTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.RecoveryTests(methodName="test_real_recovery_retains_quarantine")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.restore()
        self.f = f
        self.raw = f.sign()
        self.original = dict(archive=f.archive, attestation_pin=digest(self.raw), nonce=f.nonce)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "ledger.sqlite"
        ledger.initialize(self.path)

    def append(self, **changes):
        args = dict(path=self.path, originals=(), reviewers=self.f.roster, witnesses=self.roster,
                    keys=self.keys, prior_head=ZERO, prior_count=0, original=self.original,
                    attestation=self.raw)
        args.update(changes)
        return ledger.append(**args)

    def inspect(self, head=ZERO, count=0, originals=()):
        return ledger.inspect(self.path, originals, self.f.roster, self.roster, head, count)

    def test_real_registration(self):
        result = self.append()
        verified = self.inspect(result["head"], 1, (self.original,))
        self.assertTrue(verified["quarantine"])
        self.assertEqual(verified["authorization"], "DENY")

    def test_stale_anchor_denied(self):
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_missing_original_denied(self):
        result = self.append()
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["head"], 1)

    def test_wrong_attestation_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.append(original=dict(self.original, attestation_pin=ZERO))

    def test_same_state_new_nonce_denied(self):
        first = self.append()
        raw = self.f.sign(nonce="a"*64)
        candidate = dict(self.original, attestation_pin=digest(raw), nonce="a"*64)
        with self.assertRaises(EvidenceRejected):
            self.append(originals=(self.original,), prior_count=1, prior_head=first["head"],
                        original=candidate, attestation=raw)

    def test_reviewer_witness_overlap_denied(self):
        keys = (self.f.keys[0], self.keys[0])
        roster = {public_id(k.public_key()): k.public_key() for k in keys}
        with self.assertRaises(EvidenceRejected):
            self.append(keys=keys, witnesses=roster)

    def test_forged_checkpoint_denied(self):
        result = self.append()
        doc = json.loads(result["checkpoint"])
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_records SET checkpoint=?,record_digest=?", (raw,digest(raw)))
        with self.assertRaises(EvidenceRejected):
            self.inspect(digest(raw), 1, (self.original,))

    def test_deleted_record_denied(self):
        result = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM recovery_records")
        with self.assertRaises(EvidenceRejected):
            self.inspect(result["head"], 1, (self.original,))

    def test_post_insert_failure_rolls_back(self):
        real = ledger._replay
        def fail(*args):
            if args[-1] == 1:
                raise EvidenceRejected("injected")
            return real(*args)
        with patch.object(ledger, "_replay", side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.inspect()["count"], 0)

    def test_concurrent_append_one_wins(self):
        def write():
            try:
                self.append()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: write(), range(2))), [False, True])

    def test_read_only(self):
        result = self.append()
        before = self.path.read_bytes()
        self.inspect(result["head"], 1, (self.original,))
        self.assertEqual(self.path.read_bytes(), before)

    def test_second_generation_real_prefix(self):
        import shutil
        source = self.f.archive["source"]
        historical = dict(source)
        for key in ("path", "local"):
            target = self.folder / (key + ".sqlite")
            shutil.copyfile(source[key], target)
            historical[key] = target
        first_original = dict(self.original, archive=dict(self.f.archive, source=historical))
        first = self.append(original=first_original)
        pub = self.f.f.f.f
        mixed = pub.f
        raw = mixed.f.endpoint_event(mixed.f.new)
        head = digest(raw)
        cp = mixed.checkpoint((mixed.f.rotation, raw), 3, head)
        mixed.append(prior_checkpoint=mixed.after, prior_pin=digest(mixed.after),
                     next_checkpoint=cp, next_pin=digest(cp), event=raw, event_pin=head)
        receipt = pub.publish(prior_generation=2, prior_receipt_pin=source["external_receipt_pin"],
                              checkpoint=cp, checkpoint_pin=digest(cp))
        source.update(external_generation=3, external_receipt_pin=receipt["receipt_digest"],
                      checkpoint=cp, checkpoint_pin=digest(cp))
        next_raw = self.f.sign(nonce="b"*64)
        next_original = dict(self.original, attestation_pin=digest(next_raw), nonce="b"*64)
        result = self.append(originals=(first_original,), prior_count=1, prior_head=first["head"],
                             original=next_original, attestation=next_raw)
        self.assertEqual(self.inspect(result["head"], 2, (first_original, next_original))["count"], 2)
