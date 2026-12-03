"""v11.3 chain, rollback, cycle gap and custody receipt regression tests."""
import base64
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_custody_v112 import CustodySegmentChallengeTests, CHALLENGE
from verify_scm_ci_incident import EvidenceRejected
from witness_handoff_lineage_v79 import ZERO
from witness_publication_archive_receipt_custody_v112 import attest
from witness_publication_archive_receipt_custody_journal_v113 import (
    initialize, append, inspect
)


class CustodyInspectionJournalTests(unittest.TestCase):
    def setUp(self):
        fixture = CustodySegmentChallengeTests(methodName="test_two_independent_custodians")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "inspection-v113.sqlite"
        initialize(self.path)
        self.head = ZERO

    def append(self, challenge=CHALLENGE, cycle=1, receipts=None, prior=None):
        return append(
            self.path, self.fx.bundle, challenge, cycle,
            self.head if prior is None else prior, self.fx.pin,
            self.fx.receipts if receipts is None else receipts,
            self.fx.exporter.public_key(), self.fx.fx.roster, self.fx.keys)

    def verify(self, head=None, count=None):
        return inspect(
            self.path, self.head if head is None else head, self.fx.bundle,
            self.fx.pin, self.fx.exporter.public_key(),
            self.fx.fx.roster, self.fx.keys, count)

    def second_receipts(self):
        challenge = "b" * 64
        receipts = [attest(self.fx.bundle, challenge, self.fx.pin,
                           self.fx.exporter.public_key(), self.fx.fx.roster, key)
                    for key in self.fx.signers]
        return challenge, receipts

    def test_empty_genesis(self):
        self.assertEqual(self.verify(count=0)["cycles"], 0)

    def test_one_inspection_cycle(self):
        self.head = self.append()["latest_digest"]
        self.assertEqual(self.verify(count=1)["cycles"], 1)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_two_successive_inspections(self):
        self.head = self.append()["latest_digest"]
        challenge, receipts = self.second_receipts()
        self.head = self.append(challenge, 2, receipts)["latest_digest"]
        self.assertEqual(self.verify(count=2)["cycles"], 2)

    def test_no_duplicate_challenge(self):
        self.head = self.append()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.append(cycle=2)

    def test_wrong_external_head_denied(self):
        self.head = self.append()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_missing_expected_inspection_denied(self):
        self.head = self.append()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.verify(count=2)

    def test_cycle_skip_denied(self):
        challenge, receipts = self.second_receipts()
        with self.assertRaises(EvidenceRejected):
            self.append(challenge, 2, receipts)

    def test_duplicate_cycle_denied(self):
        self.head = self.append()["latest_digest"]
        challenge, receipts = self.second_receipts()
        with self.assertRaises(EvidenceRejected):
            self.append(challenge, 1, receipts)

    def test_stale_append_pin_denied(self):
        self.head = self.append()["latest_digest"]
        challenge, receipts = self.second_receipts()
        with self.assertRaises(EvidenceRejected):
            self.append(challenge, 2, receipts, prior=ZERO)

    def test_changed_challenge_receipts_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(challenge="c" * 64)

    def test_missing_custodian_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.append(receipts=[self.fx.receipts[0]])

    def test_history_row_deletion_denied(self):
        self.head = self.append()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM custody_inspection_cycles WHERE cycle=1")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_historical_event_denied(self):
        self.head = self.append()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE custody_inspection_cycles SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_archived_segment_denied(self):
        self.head = self.append()["latest_digest"]
        segment = self.fx.bundle / "segment-000001.json"
        segment.write_bytes(segment.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_segment_denied(self):
        self.head = self.append()["latest_digest"]
        (self.fx.bundle / "segment-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_replay_old_file_database_denied(self):
        before = self.path.read_bytes()
        self.head = self.append()["latest_digest"]
        self.path.write_bytes(before)
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_resigned_invalid_inspection_not_accepted(self):
        outsider = Ed25519PrivateKey.generate()
        forged = attest(self.fx.bundle, CHALLENGE, self.fx.pin,
                        self.fx.exporter.public_key(), self.fx.fx.roster, outsider)
        with self.assertRaises(EvidenceRejected):
            self.append(receipts=[self.fx.receipts[0], forged])

    def test_reinitialize_existing_journal_denied(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
