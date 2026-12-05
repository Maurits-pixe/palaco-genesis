"""v12.7 signed conflict archive checkpoints and anti-rollback regressions."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_split_view_journal_v126 import (
    DualCustodianSplitViewTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_conflict_archive_v127 import (
    create_checkpoint, verify_checkpoint, compare_independently_verified_claims,
)

NONCE = "a" * 64


class DualCustodianConflictArchiveTests(unittest.TestCase):
    def setUp(self):
        fixture = DualCustodianSplitViewTests(methodName="test_two_signed_conflicting_successors")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        fixture.append_one()
        self.signers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.keys = {public_id(k.public_key()): k.public_key()
                     for k in self.signers}
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "journal": self.fx.path,
            "independently_pinned_journal_head": self.fx.head,
            "independently_pinned_count": 1,
            "independently_sourced_conflicts": self.fx.sources,
            "independently_pinned_prior_checkpoint": ZERO,
            "nonce": NONCE, "custodians": self.signers,
        }
        args.update(changes)
        return create_checkpoint(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = {
            "journal": self.fx.path,
            "independently_pinned_journal_head": self.fx.head,
            "independently_pinned_count": 1,
            "independently_sourced_conflicts": self.fx.sources,
            "independently_pinned_prior_checkpoint": ZERO,
            "independently_pinned_current_checkpoint": digest(signed),
            "nonce": NONCE,
            "independently_trusted_custodians": self.keys,
        }
        args.update(changes)
        return verify_checkpoint(signed, **args)

    def test_valid_dual_signed_checkpoint(self):
        checked = self.verify()
        self.assertEqual(checked["sequence"], 1)
        self.assertEqual(checked["authorization"], "DENY")

    def test_two_distinct_custodians(self):
        self.assertEqual(len(json.loads(self.raw)["signatures"]), 2)

    def test_same_custodian_twice_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.signers[0], self.signers[0]))

    def test_wrong_trusted_custodian_denied(self):
        changed = dict(self.keys)
        changed.pop(next(iter(changed)))
        stranger = Ed25519PrivateKey.generate().public_key()
        changed[public_id(stranger)] = stranger
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_custodians=changed)

    def test_missing_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        raw = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=raw)

    def test_invalid_signature_even_with_matching_digest(self):
        changed = json.loads(self.raw)
        identity = next(iter(changed["signatures"]))
        changed["signatures"][identity] = "AA=="
        raw = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=raw)

    def test_independent_current_pin_mismatch(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_current_checkpoint=ZERO)

    def test_independent_prior_pin_mismatch(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_prior_checkpoint="b" * 64)

    def test_nonce_replay_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="f" * 64)

    def test_wrong_journal_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_journal_head=ZERO)

    def test_missing_original_conflict_evidence(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_sourced_conflicts=[])

    def test_wrong_high_water_count(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_count=2)

    def test_modified_historical_record_denied(self):
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE split_view_conflicts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_removed_historical_record_denied(self):
        with sqlite3.connect(self.fx.path) as con:
            con.execute("DELETE FROM split_view_conflicts")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_original_signed_claim_denied(self):
        changed = {**self.fx.source, "claim_b": self.fx.source["claim_b"] + b" "}
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_sourced_conflicts=[changed])

    def test_same_archive_claims(self):
        checked = self.verify()
        comparison = compare_independently_verified_claims(
            checked, checked, ZERO, ZERO)
        self.assertEqual(comparison["classification"], "MATCHING_VERIFIED_ARCHIVE_HEADS")

    def test_distinct_independently_verified_heads_are_reported(self):
        checked = self.verify()
        other = {**checked, "journal_head": "f" * 64}
        comparison = compare_independently_verified_claims(
            checked, other, ZERO, ZERO)
        self.assertEqual(comparison["classification"], "CONFLICTING_VERIFIED_ARCHIVE_HEADS")
        self.assertEqual(comparison["authorization"], "DENY")

    def test_unrelated_archive_predecessors_denied(self):
        checked = self.verify()
        with self.assertRaises(EvidenceRejected):
            compare_independently_verified_claims(checked, checked, ZERO, "f" * 64)

    def test_noncanonical_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
