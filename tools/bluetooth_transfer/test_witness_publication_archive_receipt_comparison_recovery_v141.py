"""v14.1 interrupted SQLite comparison write: signed recovery and no reissue."""
import json
import sqlite3
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_comparison_ledger_v140 import (
    DurableComparisonLedgerTests,
)
from witness_publication_archive_receipt_comparison_recovery_v141 import (
    create_ticket, verify_ticket, inspect_recovery,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class ReadOnlyInterruptedComparisonRecoveryTests(unittest.TestCase):
    def setUp(self):
        fixture = DurableComparisonLedgerTests(
            methodName="test_atomic_first_receipt_and_independent_replay")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        self.auditors = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.audit_roster = {
            public_id(k.public_key()): k.public_key() for k in self.auditors}
        self.ticket = self.make_ticket()

    def make_ticket(self, **changes):
        args = {
            "candidate": self.fx.fx.raw,
            "independent_prior_head": ZERO,
            "independent_prior_count": 0,
            "independent_source": self.fx.evidence,
            "trusted_custodians": self.fx.fx.roster,
            "auditors": self.auditors,
        }
        args.update(changes)
        return create_ticket(**args)

    def verify_ticket(self, ticket=None, **changes):
        signed = self.ticket if ticket is None else ticket
        args = {
            "raw": signed, "independent_ticket_digest": digest(signed),
            "candidate": self.fx.fx.raw, "independent_prior_head": ZERO,
            "independent_prior_count": 0,
            "independent_source": self.fx.evidence,
            "trusted_custodians": self.fx.fx.roster,
            "trusted_auditors": self.audit_roster,
        }
        args.update(changes)
        return verify_ticket(**args)

    def inspect(self, ticket=None, **changes):
        signed = self.ticket if ticket is None else ticket
        args = {
            "path": self.fx.path,
            "ticket": signed, "independent_ticket_digest": digest(signed),
            "candidate": self.fx.fx.raw,
            "independent_prior_head": ZERO,
            "independent_prior_count": 0,
            "independent_prior_sources": [],
            "independent_source": self.fx.evidence,
            "trusted_custodians": self.fx.fx.roster,
            "trusted_auditors": self.audit_roster,
        }
        args.update(changes)
        return inspect_recovery(**args)

    def test_prepared_but_never_committed_no_automatic_retry(self):
        result = self.inspect()
        self.assertEqual(result["classification"], "PREPARED_NOT_COMMITTED_NO_RETRY")
        self.assertEqual(result["observed_count"], 0)
        self.assertEqual(self.fx.rows(), 0)
        self.assertEqual(result["authorization"], "DENY")

    def test_exactly_once_committed_no_reissue(self):
        self.fx.store_first()
        result = self.inspect()
        self.assertEqual(result["classification"], "EXACT_CANDIDATE_COMMITTED_NO_REISSUE")
        self.assertEqual(result["observed_count"], 1)
        self.assertEqual(result["observed_head"], digest(self.fx.fx.raw))
        self.assertEqual(self.fx.rows(), 1)

    def test_ticket_has_two_approved_signature_checks(self):
        verified = self.verify_ticket()
        self.assertEqual(verified["status"], "VERIFIED_PINNED_RECOVERY_TICKET")
        self.assertEqual(verified["candidate_digest"], digest(self.fx.fx.raw))

    def test_reproducible_recovery_ticket(self):
        self.assertEqual(self.ticket, self.make_ticket())

    def test_missing_independent_ticket_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_ticket_digest=ZERO)

    def test_wrong_candidate_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(candidate=b"{}")

    def test_wrong_prior_anchor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_prior_head="a" * 64)

    def test_noncanonical_recovery_ticket_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(ticket=self.ticket + b" ")

    def test_forged_auditor_signature_denied(self):
        document = json.loads(self.ticket)
        document["signatures"][next(iter(document["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.inspect(ticket=serialize(document))

    def test_missing_second_auditor_signature_denied(self):
        document = json.loads(self.ticket)
        document["signatures"].pop(next(iter(document["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.inspect(ticket=serialize(document))

    def test_duplicate_ticket_auditor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.make_ticket(auditors=(self.auditors[0], self.auditors[0]))

    def test_unknown_auditor_denied(self):
        roster = dict(self.audit_roster)
        roster.pop(next(iter(roster)))
        outsider = Ed25519PrivateKey.generate().public_key()
        roster[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.inspect(trusted_auditors=roster)

    def test_nonce_replacement_denied(self):
        source = dict(self.fx.evidence)
        source["nonce"] = "b" * 64
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_source=source)

    def test_missing_original_sources_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_prior_sources=[self.fx.evidence])

    def test_missing_database_does_not_create_new_ledger(self):
        not_created = self.fx.path.parent / "missing.sqlite"
        with self.assertRaises(EvidenceRejected):
            self.inspect(path=not_created)
        self.assertFalse(not_created.exists())

    def test_altered_committed_row_denied(self):
        self.fx.store_first()
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE comparison_receipts SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_removed_committed_row_not_accepted_under_wrong_prior_pin(self):
        self.fx.store_first()
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_prior_count=1)

    def test_unsettled_journal_sidecar_quarantined(self):
        sidecar = Path(str(self.fx.path) + "-journal")
        sidecar.write_bytes(b"unfinished transaction")
        with self.assertRaises(EvidenceRejected):
            self.inspect()
        self.assertEqual(self.fx.rows(), 0)

    def test_read_only_probe_does_not_insert_receipt(self):
        self.inspect()
        self.inspect()
        self.assertEqual(self.fx.rows(), 0)


if __name__ == "__main__":
    unittest.main()
