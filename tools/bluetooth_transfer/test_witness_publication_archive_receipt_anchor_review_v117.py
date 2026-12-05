"""v11.7 external-anchor interrupted-commit review negative regressions."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_epoch_write_v116 import GuardedEpochWriteTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_anchor_review_v117 import (
    create_review, verify_review, PENDING, SYNC,
)

CHALLENGE = "c" * 64


class DenyOnlyAnchorReviewTests(unittest.TestCase):
    def setUp(self):
        fx = GuardedEpochWriteTests(methodName="test_same_epoch_append")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.reviewer = Ed25519PrivateKey.generate()

    def args(self):
        fx = self.fx
        return dict(
            journal=fx.journal, archive=fx.archive,
            challenge=CHALLENGE,
            independently_pinned_prior_head=fx.old_head,
            prior_cycles=1,
            independently_pinned_archive_head=fx.archive_head,
            prior_epochs=fx.prior_epochs, proposed_epochs=fx.next_epochs,
            independently_pinned_prior_registry=fx.prior_pin,
            independently_approved_next_registry=fx.next_pin,
            exporter=fx.fx.fx.fx.exporter.public_key(),
            recipients=fx.fx.fx.fx.fx.roster,
        )

    def sign(self, **kw):
        args = self.args()
        args.update(kw)
        return create_review(**args, reviewer=self.reviewer)

    def verify(self, raw, pin=None, reviewer=None, **kw):
        args = self.args()
        args.update(kw)
        return verify_review(
            raw, **args,
            independently_trusted_reviewer=self.reviewer.public_key()
            if reviewer is None else reviewer,
            independently_pinned_review_digest=digest(raw) if pin is None else pin,
        )

    def test_in_sync_still_denied(self):
        raw = self.sign()
        result = self.verify(raw)
        self.assertEqual(result["classification"], SYNC)
        self.assertEqual(result["authorization"], "DENY")

    def test_one_local_commit_pending_external_pin(self):
        self.fx.write()
        raw = self.sign()
        result = self.verify(raw)
        self.assertEqual(result["classification"], PENDING)
        self.assertEqual(result["next_cycles"], 2)
        self.assertEqual(result["authorization"], "DENY")

    def test_rotated_next_epoch_pending_external_pin(self):
        self.fx.enable_rotation()
        self.fx.write()
        raw = self.sign()
        self.assertEqual(self.verify(raw)["classification"], PENDING)

    def test_no_local_write_may_approve_new_roster(self):
        self.fx.enable_rotation()
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_two_unanchored_commits_refused(self):
        self.fx.write()
        from witness_publication_archive_receipt_custody_v112 import attest
        import base64
        from witness_publication_archive_receipt_custody_v112 import inventory
        challenge = "d" * 64
        receipts = [attest(self.fx.archive, challenge, self.fx.archive_head,
                           self.fx.fx.fx.fx.exporter.public_key(),
                           self.fx.fx.fx.fx.fx.roster, key) for key in self.fx.keys]
        root, _ = inventory(self.fx.archive)
        with sqlite3.connect(self.fx.journal) as con:
            previous = con.execute(
                "SELECT event_digest FROM custody_inspection_cycles WHERE cycle=2"
            ).fetchone()[0]
            event = {"version": "PALACO-BT-CI-INSPECTION-CYCLE-JOURNAL-V1",
                     "cycle": 3, "previous_digest": previous,
                     "challenge": challenge, "root_sha256": root,
                     "history_head": self.fx.archive_head,
                     "receipts_b64": [base64.b64encode(r).decode("ascii") for r in receipts],
                     "decision": "HOLD", "authorization": "DENY"}
            raw_event = serialize(event)
            con.execute("INSERT INTO custody_inspection_cycles VALUES (?,?,?,?,?,?)",
                        (3, challenge, root, previous, digest(raw_event), raw_event))
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_stale_independent_prior_head(self):
        self.fx.write()
        with self.assertRaises(EvidenceRejected):
            self.sign(independently_pinned_prior_head=ZERO)

    def test_unauthorized_next_registry_pin(self):
        self.fx.write()
        with self.assertRaises(EvidenceRejected):
            self.sign(independently_approved_next_registry=ZERO)

    def test_missing_local_commit(self):
        self.fx.write()
        with sqlite3.connect(self.fx.journal) as con:
            con.execute("DELETE FROM custody_inspection_cycles WHERE cycle=2")
        # No local append is correctly classified as in-sync, not evidence that
        # an operation was attempted. It must not be used to approve an advance.
        self.assertEqual(self.verify(self.sign())["classification"], SYNC)

    def test_modified_historical_inspection(self):
        self.fx.write()
        with sqlite3.connect(self.fx.journal) as con:
            con.execute("UPDATE custody_inspection_cycles SET payload=x'0102' WHERE cycle=1")
        with self.assertRaises(EvidenceRejected):
            self.sign()

    def test_review_wrong_reviewer(self):
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw, reviewer=Ed25519PrivateKey.generate().public_key())

    def test_changed_review_signature(self):
        raw = self.sign()
        doc = json.loads(raw)
        doc["signature"] = "AA=="
        altered = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(altered)

    def test_stale_review_digest(self):
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw, pin=ZERO)

    def test_stale_review_after_local_commit(self):
        raw = self.sign()
        self.fx.write()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw)

    def test_changed_archive_file(self):
        raw = self.sign()
        segment = self.fx.archive / "segment-000001.json"
        segment.write_bytes(segment.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify(raw)

    def test_wrong_challenge(self):
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw, challenge="f" * 64)

    def test_noncanonical_review(self):
        raw = self.sign()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw + b" ")


if __name__ == "__main__":
    unittest.main()
