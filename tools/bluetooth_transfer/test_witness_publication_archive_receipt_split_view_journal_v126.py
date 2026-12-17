"""v12.6 signed, append-only split-view conflict journal regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_transition_journal_v125 import (
    WitnessedTransitionJournalTests,
)
from witness_publication_archive_receipt_epoch_transition_v124 import (
    create_checkpoint,
)
from witness_publication_archive_receipt_split_view_journal_v126 import (
    initialize, append, inspect, sign_receipt,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest


class DualCustodianSplitViewTests(unittest.TestCase):
    def setUp(self):
        fixture = WitnessedTransitionJournalTests(
            methodName="test_identical_signed_claim_detection")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "conflicts.sqlite"
        initialize(self.path)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        alternate = create_checkpoint(
            **fixture.fx.arguments(), nonce="a" * 64,
            old_governor=fixture.fx.old_governor,
            new_governor=fixture.fx.new_governor)
        self.source = {
            "claim_a": fixture.source["checkpoint"],
            "claim_b": alternate,
            "source_a": fixture.source,
            "source_b": {**fixture.source, "checkpoint": alternate,
                         "nonce": "a" * 64},
            "custodians": roster,
        }
        self.sources = []
        self.head = ZERO

    def receipts(self, sequence=1, prior=ZERO, source=None):
        current = self.source if source is None else source
        a, b = sorted((digest(current["claim_a"]), digest(current["claim_b"])))
        return [sign_receipt(sequence, prior, a, b, key) for key in self.keys]

    def write(self, source=None, receipts=None, prior=None, sources=None):
        return append(self.path, self.head if prior is None else prior,
                      self.sources if sources is None else sources,
                      self.source if source is None else source,
                      self.receipts() if receipts is None else receipts)

    def verify(self, head=None, count=None, sources=None):
        return inspect(self.path, self.head if head is None else head,
                       len(self.sources) if count is None else count,
                       self.sources if sources is None else sources)

    def append_one(self):
        result = self.write()
        self.head = result["latest_digest"]
        self.sources.append(self.source)
        return result

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return con.execute("SELECT COUNT(*) FROM split_view_conflicts").fetchone()[0]

    def test_empty_register(self):
        self.assertEqual(self.verify()["entries"], 0)

    def test_two_signed_conflicting_successors(self):
        result = self.append_one()
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(self.verify()["entries"], 1)

    def test_duplicate_conflict_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(2, self.head))
        self.assertEqual(self.rows(), 1)

    def test_duplicate_custodian_denied(self):
        receipt = self.receipts()[0]
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=[receipt, receipt])

    def test_missing_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts()[:1])

    def test_untrusted_custodian_denied(self):
        outsider = Ed25519PrivateKey.generate()
        a, b = sorted((digest(self.source["claim_a"]), digest(self.source["claim_b"])))
        changed = [self.receipts()[0], sign_receipt(1, ZERO, a, b, outsider)]
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=changed)

    def test_wrong_predecessor_signature_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.write(receipts=self.receipts(prior="f" * 64))

    def test_forged_conflicting_claim_denied(self):
        changed = {**self.source, "claim_b": self.source["claim_b"] + b" "}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_identical_claims_denied(self):
        changed = {**self.source, "claim_b": self.source["claim_a"],
                   "source_b": self.source["source_a"]}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_stale_high_water_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_expected_count_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(count=2)

    def test_missing_external_source_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.verify(sources=[])

    def test_deleted_conflict_record_denied(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM split_view_conflicts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_conflict_record_denied(self):
        self.append_one()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE split_view_conflicts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_stale_append_denied(self):
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(prior=ZERO, sources=self.sources)

    def test_changed_original_snapshot_denied(self):
        changed = {**self.source,
                   "source_a": {**self.source["source_a"], "prior_head": ZERO}}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_missing_original_governor_denied(self):
        changed = {**self.source,
                   "source_a": {**self.source["source_a"],
                                "old_governor": Ed25519PrivateKey.generate().public_key()}}
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed)

    def test_reversed_claim_order_is_same_pair(self):
        changed = {**self.source, "claim_a": self.source["claim_b"],
                   "claim_b": self.source["claim_a"],
                   "source_a": self.source["source_b"],
                   "source_b": self.source["source_a"]}
        self.append_one()
        with self.assertRaises(EvidenceRejected):
            self.write(source=changed, receipts=self.receipts(2, self.head, changed))

    def test_existing_database_not_reinitialized(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
