"""v12.2 historical checkpoint-witness epoch verification regressions."""
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_succession_v121 import (
    RecoveryCheckpointSuccessionTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_v114 import (
    create_transition, roster_digest,
)
from witness_publication_archive_receipt_checkpoint_succession_v121 import (
    append as append_succession, sign_receipt,
)
from witness_publication_archive_receipt_checkpoint_witness_epochs_v122 import (
    registry_digest, inspect_epochs,
)


class HistoricalCheckpointWitnessEpochTests(unittest.TestCase):
    def setUp(self):
        fx = RecoveryCheckpointSuccessionTests(methodName="test_empty_succession")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.roster1 = fx.genesis["witnesses"]
        self.a, self.b = fx.witnesses
        self.c = Ed25519PrivateKey.generate()
        self.roster2 = {public_id(k.public_key()): k.public_key()
                        for k in (self.b, self.c)}
        self.governor1 = Ed25519PrivateKey.generate()
        self.governor2 = Ed25519PrivateKey.generate()
        self.transition = create_transition(
            2, roster_digest(self.roster1), self.roster1,
            self.roster2, self.governor1, self.governor2)
        self.epochs = [{
            "start_sequence": 1, "revision": 1, "witnesses": self.roster1,
            "transition": None, "transition_digest": ZERO,
            "old_governor": None, "new_governor": None
        }]
        self.pin = None

    def append_first(self):
        self.fx.append_genesis()
        self.pin = registry_digest(self.epochs, 1)

    def append_rotated(self):
        self.append_first()
        second = self.fx.second_checkpoint()
        second["witnesses"] = self.roster2
        receipts = [sign_receipt(2, self.fx.head,
                                digest(second["checkpoint"]), key)
                    for key in (self.b, self.c)]
        result = append_succession(self.fx.journal, self.fx.head,
                                  self.fx.sources, second, receipts)
        self.fx.head = result["latest_digest"]
        self.fx.sources.append(second)
        self.epochs.append({
            "start_sequence": 2, "revision": 2,
            "witnesses": self.roster2,
            "transition": self.transition,
            "transition_digest": digest(self.transition),
            "old_governor": self.governor1.public_key(),
            "new_governor": self.governor2.public_key()
        })
        self.pin = registry_digest(self.epochs, 2)

    def verify(self, head=None, pin=None, count=None, epochs=None, sources=None):
        n = len(self.fx.sources) if count is None else count
        return inspect_epochs(
            self.fx.journal, self.fx.head if head is None else head,
            self.pin if pin is None else pin,
            n, self.epochs if epochs is None else epochs,
            self.fx.sources if sources is None else sources)

    def test_one_original_witness_epoch(self):
        self.append_first()
        self.assertEqual(self.verify()["entries"], 1)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_rotated_witness_epoch_preserves_first_receipts(self):
        self.append_rotated()
        result = self.verify()
        self.assertEqual((result["entries"], result["epochs"]), (2, 2))

    def test_current_roster_cannot_revalidate_old_receipts(self):
        self.append_rotated()
        changed = [{**self.epochs[0], "witnesses": self.roster2}, self.epochs[1]]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_missing_signed_transition_denied(self):
        self.append_rotated()
        changed = [self.epochs[0], {**self.epochs[1], "transition": None}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_untrusted_successor_governor_denied(self):
        self.append_rotated()
        changed = [self.epochs[0], {**self.epochs[1],
                   "new_governor": Ed25519PrivateKey.generate().public_key()}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_stale_registry_pin_denied(self):
        self.append_rotated()
        old = registry_digest(self.epochs[:1], 1)
        with self.assertRaises(EvidenceRejected):
            self.verify(pin=old)
        self.assertNotEqual(old, ZERO)

    def test_wrong_trusted_journal_head_denied(self):
        self.append_rotated()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_missing_historical_checkpoint_source_denied(self):
        self.append_rotated()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=self.fx.sources[:1])

    def test_unauthorized_epoch_boundary_denied(self):
        self.append_rotated()
        changed = [self.epochs[0], {**self.epochs[1], "start_sequence": 1}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_future_epoch_denied(self):
        self.append_rotated()
        changed = [self.epochs[0], {**self.epochs[1], "start_sequence": 3}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_wrong_transition_digest_denied(self):
        self.append_rotated()
        changed = [self.epochs[0], {**self.epochs[1], "transition_digest": ZERO}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=changed)

    def test_modified_historical_checkpoint_event_denied(self):
        self.append_rotated()
        with sqlite3.connect(self.fx.journal) as con:
            con.execute("UPDATE checkpoint_succession SET payload=x'0102' WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_deleted_earlier_checkpoint_denied(self):
        self.append_rotated()
        with sqlite3.connect(self.fx.journal) as con:
            con.execute("DELETE FROM checkpoint_succession WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_revoked_old_signer_not_accepted_in_new_epoch(self):
        self.append_rotated()
        altered = [self.epochs[0], {**self.epochs[1], "witnesses": self.roster1}]
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=altered)

    def test_reordered_epoch_definitions_denied(self):
        self.append_rotated()
        with self.assertRaises(EvidenceRejected):
            self.verify(epochs=list(reversed(self.epochs)))

    def test_wrong_expected_entry_count_denied(self):
        self.append_rotated()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=1)


if __name__ == "__main__":
    unittest.main()
