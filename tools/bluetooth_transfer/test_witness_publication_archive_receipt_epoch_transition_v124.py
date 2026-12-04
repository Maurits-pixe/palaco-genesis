"""v12.4 dual-governor checkpoint epoch transition security regressions."""
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_epoch_write_v123 import (
    TransactionalWitnessEpochWriterTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_epoch_transition_v124 import (
    create_checkpoint, verify_checkpoint,
)

NONCE = "e" * 64


class DualGovernorEpochTransitionTests(unittest.TestCase):
    def setUp(self):
        fixture = TransactionalWitnessEpochWriterTests(
            methodName="test_rotated_witness_append_preserves_old_signatures")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.prior_journal = Path(folder.name) / "before.sqlite"
        shutil.copy2(fixture.fx.fx.journal, self.prior_journal)
        fixture.rotate()
        self.outcome = fixture.write()
        self.next_journal = fixture.fx.fx.journal
        self.prior_sources = fixture.fx.fx.sources[:]
        self.next_sources = self.prior_sources + [fixture.second]
        self.old_governor = fixture.fx.governor1
        self.new_governor = fixture.fx.governor2
        self.raw = self.sign()

    def arguments(self):
        fx = self.fx
        return dict(
            prior_journal=self.prior_journal,
            next_journal=self.next_journal,
            prior_head=fx.old_head,
            next_head=self.outcome["latest_digest"],
            prior_registry=fx.old_pin,
            next_registry=self.outcome["epoch_registry_digest"],
            prior_epochs=fx.fx.epochs,
            next_epochs=fx.next_epochs,
            prior_sources=self.prior_sources,
            next_sources=self.next_sources,
        )

    def sign(self, **changes):
        kwargs = self.arguments()
        kwargs.update(changes)
        return create_checkpoint(**kwargs, nonce=NONCE,
                                 old_governor=self.old_governor,
                                 new_governor=self.new_governor)

    def verify(self, raw=None, nonce=NONCE, pin=None,
               old_governor=None, new_governor=None, **changes):
        evidence = self.raw if raw is None else raw
        kwargs = self.arguments()
        kwargs.update(changes)
        return verify_checkpoint(
            evidence, **kwargs, nonce=nonce,
            independently_trusted_old_governor=(
                self.old_governor.public_key() if old_governor is None else old_governor),
            independently_approved_new_governor=(
                self.new_governor.public_key() if new_governor is None else new_governor),
            independently_pinned_checkpoint_digest=digest(evidence) if pin is None else pin,
        )

    def test_valid_dual_signed_transition_hold(self):
        result = self.verify()
        self.assertEqual(result["next_sequence"], 2)
        self.assertEqual(result["authorization"], "DENY")

    def test_stale_independent_checkpoint_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pin=ZERO)

    def test_stale_prior_journal_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_head=ZERO)

    def test_stale_next_journal_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_head=ZERO)

    def test_stale_prior_epoch_registry_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_registry=ZERO)

    def test_stale_next_epoch_registry_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_registry=ZERO)

    def test_wrong_trusted_old_governor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(old_governor=Ed25519PrivateKey.generate().public_key())

    def test_wrong_approved_new_governor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(new_governor=Ed25519PrivateKey.generate().public_key())

    def test_changed_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_mutated_signature_matching_hash_denied(self):
        doc = json.loads(self.raw)
        doc["old_signature"] = "AA=="
        changed = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=changed, pin=digest(changed))

    def test_modified_historical_source_denied(self):
        changed = [*self.prior_sources]
        changed[0] = {**changed[0], "journal_head": "f" * 64}
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_sources=changed)

    def test_missing_historical_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_sources=[])

    def test_changed_historical_snapshot_denied(self):
        with sqlite3.connect(self.prior_journal) as con:
            con.execute("DELETE FROM checkpoint_succession")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_concurrent_competing_successor_denied(self):
        with sqlite3.connect(self.next_journal) as con:
            con.execute("UPDATE checkpoint_succession SET payload=x'0102' WHERE sequence=2")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_rotated_transition_denied(self):
        altered = [self.fx.next_epochs[0],
                   {**self.fx.next_epochs[1], "transition": None}]
        with self.assertRaises(EvidenceRejected):
            self.verify(next_epochs=altered)

    def test_read_only_no_promotion(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_DENY_ONLY_EPOCH_TRANSITION_CHECKPOINT")
        self.assertEqual(result["decision"], "HOLD")


if __name__ == "__main__":
    unittest.main()
