"""v14.4 complete signed recovery-handoff register and rollback tests."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_recovery_handoff_v143 import (
    PortableRecoveryHistoryHandoffTests,
)
from witness_publication_archive_receipt_recovery_handoff_registry_v144 import (
    create_event, verify_event, initialize, inspect, append,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "a" * 64


class SignedPortableRecoveryHandoffRegistryTests(unittest.TestCase):
    def setUp(self):
        fixture = PortableRecoveryHistoryHandoffTests(
            methodName="test_roundtrip_replays_original_history")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "handoff-register.sqlite"
        initialize(self.path)
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.source = self.source_for_bundle()
        self.raw = self.sign()

    def source_for_bundle(self):
        fx = self.fx
        return {
            "raw": fx.bundle,
            "independent_bundle_digest": digest(fx.bundle),
            "independent_head": digest(fx.fx.raw),
            "independent_count": 1,
            "independently_pinned_snapshot_digests": [
                fx.fx.source["independent_snapshot_digest"]],
            "independent_sources": [fx.fx.source],
            "trusted_archivists": fx.fx.roster,
            "trusted_recipients": fx.roster,
            "nonce": "c" * 64,
        }

    def sign(self, **changes):
        args = dict(source=self.source, sequence=1, previous_digest=ZERO,
                    nonce="c" * 64, archivists=self.keys)
        args.update(changes)
        return create_event(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = dict(raw=signed, independent_event_digest=digest(signed),
                    source=self.source, sequence=1, previous_digest=ZERO,
                    nonce="c" * 64, trusted_archivists=self.roster)
        args.update(changes)
        return verify_event(**args)

    def store(self, raw=None, **changes):
        args = dict(path=self.path, pinned_prior_head=ZERO, prior_sources=[],
                    raw=self.raw if raw is None else raw,
                    next_source=self.source, nonce="c" * 64,
                    trusted_archivists=self.roster)
        args.update(changes)
        return append(**args)

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM recovery_handoff_events").fetchone()[0]

    def test_signed_handoff_event_independent_reverification(self):
        verified = self.verify()
        self.assertEqual(verified["bundle_digest"], digest(self.fx.bundle))
        self.assertEqual(verified["authorization"], "DENY")

    def test_atomic_first_handoff_and_replay(self):
        written = self.store()
        result = inspect(self.path, written["latest_digest"], 1,
                         [self.source], self.roster)
        self.assertEqual(result["entries"], 1)
        self.assertEqual(result["status"], "VERIFIED_PINNED_SIGNED_HANDOFF_REGISTRY")

    def test_empty_anchored_history(self):
        self.assertEqual(inspect(self.path, ZERO, 0, [], self.roster)["entries"], 0)

    def test_no_reinitialization(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)

    def test_forged_archivist_signature_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_missing_one_archivist_signature_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_duplicate_signers_refused(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(archivists=(self.keys[0], self.keys[0]))

    def test_untrusted_recipient_refused(self):
        src = dict(self.source)
        altered = dict(src["trusted_recipients"])
        altered.pop(next(iter(altered)))
        outsider = Ed25519PrivateKey.generate().public_key()
        altered[public_id(outsider)] = outsider
        src["trusted_recipients"] = altered
        with self.assertRaises(EvidenceRejected):
            self.verify(source=src)

    def test_altered_external_bundle_pin_denied(self):
        src = dict(self.source)
        src["independent_bundle_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(source=src)

    def test_missing_original_archive_denied(self):
        src = dict(self.source)
        src["raw"] = b""
        with self.assertRaises(EvidenceRejected):
            self.verify(source=src)

    def test_wrong_predecessor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(previous_digest="f" * 64)

    def test_changed_registry_history_head_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, ZERO, 1, [self.source], self.roster)

    def test_missing_registry_row_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM recovery_handoff_events")
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.source], self.roster)

    def test_modified_stored_archive_digest_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE recovery_handoff_events SET bundle_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, digest(self.raw), 1, [self.source], self.roster)

    def test_reused_exact_handoff_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()
        self.assertEqual(self.rows(), 1)

    def test_duplicate_bundle_under_new_nonce_denied(self):
        self.store()
        new_source = dict(self.source)
        new_source["nonce"] = "b" * 64
        with self.assertRaises(EvidenceRejected):
            event = self.sign(source=new_source, sequence=2,
                              previous_digest=digest(self.raw),
                              nonce="b" * 64)
            append(self.path, digest(self.raw), [self.source], event,
                   new_source, "b" * 64, self.roster)
        self.assertEqual(self.rows(), 1)

    def test_two_competing_writers_only_one_commits(self):
        barrier = Barrier(2)
        def writer():
            barrier.wait(timeout=10)
            try:
                self.store()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: writer(), range(2)))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(self.rows(), 1)

    def test_original_handoff_archive_unchanged(self):
        before = self.fx.bundle
        self.store()
        inspect(self.path, digest(self.raw), 1, [self.source], self.roster)
        self.assertEqual(self.fx.bundle, before)

    def test_noncanonical_record_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
