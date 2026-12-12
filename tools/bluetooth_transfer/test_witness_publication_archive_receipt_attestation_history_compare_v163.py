"""v16.3 independently replayed signed attestation history archive comparison."""
import tempfile
import unittest
from pathlib import Path

from test_witness_publication_archive_receipt_attestation_history_handoff_v162 import (
    PortableSignedAttestationHistoryTests,
)
from witness_publication_archive_receipt_attestation_history_handoff_v162 import (
    create_handoff,
)
from witness_publication_archive_receipt_comparison_proof_ledger_attestation_v160 import (
    create_proof,
)
from witness_publication_archive_receipt_proof_ledger_attestation_registry_v161 import (
    initialize, create_record, append,
)
from witness_publication_archive_receipt_attestation_history_compare_v163 import (
    compare_received_histories,
)
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "c" * 64


class IndependentlyReceivedAttestationHistoriesTests(unittest.TestCase):
    def setUp(self):
        fixture = PortableSignedAttestationHistoryTests(
            methodName="test_exact_pinned_dual_recipient_roundtrip")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.first = self.as_side(
            fixture.bundle, fixture.fx.path, digest(fixture.fx.event),
            1, [fixture.fx.original])

    def as_side(self, raw, path, head, count, sources, nonce=NONCE):
        return {
            "raw": raw, "independent_bundle_digest": digest(raw),
            "independent_database_digest": digest(path.read_bytes()),
            "independent_head": head, "independent_count": count,
            "original_attestations": sources,
            "trusted_archivists": self.fx.fx.roster,
            "trusted_recipients": self.fx.roster,
            "nonce": nonce,
        }

    def export(self, path, head, count, sources, nonce=NONCE):
        return create_handoff(path, head, count, sources, self.fx.fx.roster,
                              nonce, self.fx.recipients)

    def empty_side(self):
        path = self.root / "empty.sqlite"
        initialize(path)
        raw = self.export(path, ZERO, 0, [])
        return self.as_side(raw, path, ZERO, 0, [])

    def conflicting_side(self):
        f = self.fx.fx
        path = self.root / "conflicting.sqlite"
        initialize(path)
        alternate_proof = create_proof(
            f.fx.second, f.fx.first, "d" * 64, f.fx.keys)
        alternate_source = {
            "raw": alternate_proof,
            "independent_proof_digest": digest(alternate_proof),
            "first": f.fx.second,
            "second": f.fx.first,
            "nonce": "d" * 64,
            "trusted_auditors": f.fx.roster,
        }
        alternate_event = create_record(
            alternate_source, 1, ZERO, "d" * 64, f.keys)
        append(path, ZERO, [], alternate_event, alternate_source,
               "d" * 64, f.roster)
        bundle = self.export(
            path, digest(alternate_event), 1, [alternate_source])
        return self.as_side(
            bundle, path, digest(alternate_event), 1, [alternate_source])

    def test_same_signed_comparison_history(self):
        result = compare_received_histories(self.first, self.first)
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_ATTESTATION_REGISTERS")
        self.assertEqual(result["shared_events"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_differing_valid_receipts_same_history_not_fork(self):
        f = self.fx
        alternate = self.export(
            f.fx.path, digest(f.fx.event), 1,
            [f.fx.original], "d" * 64)
        other = self.as_side(
            alternate, f.fx.path, digest(f.fx.event), 1,
            [f.fx.original], "d" * 64)
        self.assertEqual(
            compare_received_histories(self.first, other)["classification"],
            "MATCHING_VERIFIED_ATTESTATION_REGISTERS")

    def test_valid_empty_prefix_extension(self):
        result = compare_received_histories(self.empty_side(), self.first)
        self.assertEqual(result["classification"],
                         "VERIFIED_ATTESTATION_REGISTER_PREFIX_EXTENSION")
        self.assertEqual(result["shared_events"], 0)

    def test_reverse_valid_prefix_extension(self):
        result = compare_received_histories(self.first, self.empty_side())
        self.assertEqual(result["classification"],
                         "VERIFIED_ATTESTATION_REGISTER_PREFIX_EXTENSION")

    def test_two_valid_different_first_signed_comparison_events(self):
        result = compare_received_histories(self.first, self.conflicting_side())
        self.assertEqual(result["classification"],
                         "CONFLICTING_VERIFIED_ATTESTATION_REGISTER_SUCCESSORS")
        self.assertEqual(result["shared_events"], 0)
        self.assertNotEqual(result["first_head"], result["second_head"])

    def test_missing_original_comparison_evidence_denied(self):
        modified = dict(self.first)
        modified["original_attestations"] = []
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_changed_independent_zip_pin_denied(self):
        modified = dict(self.first)
        modified["independent_bundle_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_changed_independent_database_pin_denied(self):
        modified = dict(self.first)
        modified["independent_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_changed_independent_head_denied(self):
        modified = dict(self.first)
        modified["independent_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_missing_trusted_recipient_denied(self):
        modified = dict(self.first)
        modified["trusted_recipients"] = {}
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_incomplete_original_source_denied(self):
        modified = dict(self.first)
        modified.pop("trusted_archivists")
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, modified)

    def test_original_active_database_unchanged(self):
        original = self.fx.fx.path.read_bytes()
        compare_received_histories(self.first, self.first)
        self.assertEqual(self.fx.fx.path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
