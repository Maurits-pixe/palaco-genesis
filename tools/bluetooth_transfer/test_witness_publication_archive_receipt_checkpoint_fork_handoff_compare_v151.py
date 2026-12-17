"""v15.1 independently replayed comparison of two received incident registers."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from test_witness_publication_archive_receipt_checkpoint_fork_handoff_v150 import (
    PortableForkIncidentHandoffTests,
)
from witness_publication_archive_receipt_checkpoint_fork_handoff_v150 import (
    create_handoff,
)
from witness_publication_archive_receipt_checkpoint_fork_handoff_compare_v151 import (
    compare_received_histories,
)
from witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149 import (
    initialize, append, create_record,
)
from witness_publication_archive_receipt_checkpoint_fork_incident_v148 import (
    create_incident,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class VerifiedReceivedIncidentCompareTests(unittest.TestCase):
    def setUp(self):
        fx = PortableForkIncidentHandoffTests(
            methodName="test_exact_pinned_signed_handoff_roundtrip")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.first = self.as_side(fx.bundle, fx.fx.path,
                                  digest(fx.fx.raw), 1, [fx.fx.original])

    def as_side(self, raw, path, head, count, sources):
        return {
            "raw": raw,
            "independently_pinned_bundle_digest": digest(raw),
            "independently_pinned_head": head,
            "independently_pinned_count": count,
            "independently_pinned_database_digest": digest(path.read_bytes()),
            "original_incidents": sources,
            "trusted_archivists": self.fx.fx.roster,
            "trusted_recipients": self.fx.roster,
            "nonce": NONCE,
        }

    def export(self, path, head, count, sources):
        return create_handoff(
            path, head, count, sources,
            self.fx.fx.roster, NONCE, self.fx.recipients)

    def empty_side(self):
        path = self.directory / "empty.sqlite"
        initialize(path)
        raw = self.export(path, ZERO, 0, [])
        return self.as_side(raw, path, ZERO, 0, [])

    def fork_side(self):
        fx = self.fx.fx
        path = self.directory / "fork.sqlite"
        initialize(path)
        original = dict(fx.original)
        raw_incident = create_incident(
            fx.fx.second, fx.fx.first, "b" * 64, fx.fx.keys)
        original["raw"] = raw_incident
        original["independent_incident_digest"] = digest(raw_incident)
        original["first"] = fx.fx.second
        original["second"] = fx.fx.first
        original["nonce"] = "b" * 64
        record = create_record(original, 1, ZERO, "b" * 64, fx.keys)
        append(path, ZERO, [], record, original, "b" * 64, fx.roster)
        bundle = self.export(path, digest(record), 1, [original])
        return self.as_side(bundle, path, digest(record), 1, [original])

    def test_identical_received_registers(self):
        result = compare_received_histories(self.first, self.first)
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_INCIDENT_REGISTERS")
        self.assertEqual(result["shared_events"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_identical_history_different_signed_manifest(self):
        other = self.export(self.fx.fx.path, digest(self.fx.fx.raw), 1,
                            [self.fx.fx.original])
        result = compare_received_histories(self.first, self.as_side(
            other, self.fx.fx.path, digest(self.fx.fx.raw), 1, [self.fx.fx.original]))
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_INCIDENT_REGISTERS")

    def test_valid_empty_prefix_extension(self):
        result = compare_received_histories(self.empty_side(), self.first)
        self.assertEqual(result["classification"], "VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION")
        self.assertEqual(result["shared_head"], ZERO)

    def test_valid_reverse_prefix_extension(self):
        result = compare_received_histories(self.first, self.empty_side())
        self.assertEqual(result["classification"], "VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION")

    def test_two_independently_signed_divergent_genesis_successors(self):
        other = self.fork_side()
        result = compare_received_histories(self.first, other)
        self.assertEqual(result["classification"],
                         "CONFLICTING_VERIFIED_INCIDENT_REGISTER_SUCCESSORS")
        self.assertEqual(result["shared_events"], 0)
        self.assertNotEqual(result["first_head"], result["second_head"])

    def test_missing_original_incident_denied(self):
        changed = dict(self.first)
        changed["original_incidents"] = []
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, changed)

    def test_missing_external_bundle_pin_denied(self):
        changed = dict(self.first)
        changed["independently_pinned_bundle_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, changed)

    def test_missing_external_database_pin_denied(self):
        changed = dict(self.first)
        changed["independently_pinned_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, changed)

    def test_modified_signed_archive_denied(self):
        changed = dict(self.first)
        changed["raw"] = b"invalid"
        changed["independently_pinned_bundle_digest"] = digest(b"invalid")
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, changed)

    def test_missing_required_fields_denied(self):
        changed = dict(self.first)
        changed.pop("trusted_recipients")
        with self.assertRaises(EvidenceRejected):
            compare_received_histories(self.first, changed)

    def test_original_active_database_unchanged(self):
        before = self.fx.fx.path.read_bytes()
        compare_received_histories(self.first, self.first)
        self.assertEqual(self.fx.fx.path.read_bytes(), before)

    def test_differing_bundle_receipts_are_not_fork(self):
        alternate = create_handoff(
            self.fx.fx.path, digest(self.fx.fx.raw), 1,
            [self.fx.fx.original], self.fx.fx.roster, "d" * 64, self.fx.recipients)
        changed = self.as_side(
            alternate, self.fx.fx.path, digest(self.fx.fx.raw), 1, [self.fx.fx.original])
        changed["nonce"] = "d" * 64
        result = compare_received_histories(self.first, changed)
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_INCIDENT_REGISTERS")


if __name__ == "__main__":
    unittest.main()
