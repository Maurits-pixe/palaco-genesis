"""v14.7 two-step fully signed checkpoints and conflicting verified successors."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from test_witness_publication_archive_receipt_recovery_handoff_succession_v146 import (
    VerifiedRecoveryCheckpointSuccessionTests,
)
from witness_publication_archive_receipt_recovery_handoff_registry_v144 import (
    append as append_handoff, create_event,
)
from witness_publication_archive_receipt_recovery_handoff_checkpoint_v145 import (
    create_checkpoint,
)
from witness_publication_archive_receipt_recovery_handoff_succession_v146 import (
    create_succession,
)
from witness_publication_archive_receipt_checkpoint_lineage_compare_v147 import (
    compare_verified_lineages,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class VerifiedMultiStepCheckpointLineageTests(unittest.TestCase):
    def setUp(self):
        fx = VerifiedRecoveryCheckpointSuccessionTests(
            methodName="test_exact_pinned_signed_succession")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def lineage(self, steps, terminal, **changes):
        args = {
            "steps": steps,
            "externally_pinned_genesis": self.fx.genesis,
            "externally_pinned_terminal": terminal,
            "witnesses": self.fx.witness_keys,
        }
        args.update(changes)
        raw = create_succession(**args)
        return {
            "raw": raw,
            "independent_succession_digest": digest(raw),
            "steps": steps,
            "externally_pinned_genesis": args["externally_pinned_genesis"],
            "externally_pinned_terminal": args["externally_pinned_terminal"],
            "independently_trusted_witnesses": self.fx.witness_roster,
        }

    def second_step(self, label, handoff_nonce):
        checkpoint = self.fx.fx
        registry = checkpoint.fx
        portable = registry.fx
        new_bundle = portable.export(nonce=handoff_nonce)
        new_source = registry.source_for_bundle()
        new_source["raw"] = new_bundle
        new_source["independent_bundle_digest"] = digest(new_bundle)
        new_source["nonce"] = handoff_nonce

        second_event = create_event(
            new_source, 2, digest(registry.raw),
            handoff_nonce, registry.keys)
        destination = self.directory / f"branch-{label}.sqlite"
        shutil.copy2(checkpoint.next_path, destination)
        result = append_handoff(
            destination, digest(registry.raw), [registry.source],
            second_event, new_source, handoff_nonce, registry.roster)
        self.assertEqual(result["latest_digest"], digest(second_event))
        args = {
            "prior_path": checkpoint.next_path,
            "next_path": destination,
            "prior_database_digest": digest(checkpoint.next_path.read_bytes()),
            "next_database_digest": digest(destination.read_bytes()),
            "prior_head": digest(registry.raw),
            "next_head": digest(second_event),
            "prior_count": 1,
            "next_count": 2,
            "prior_sources": [registry.source],
            "next_sources": [registry.source, new_source],
            "trusted_archivists": registry.roster,
            "nonce": "d" * 64 if label == "a" else "e" * 64,
        }
        second_checkpoint = create_checkpoint(
            **args, recipients=checkpoint.recipients)
        step = {
            "raw": second_checkpoint,
            "independent_checkpoint_digest": digest(second_checkpoint),
            **args,
            "independently_trusted_recipients": checkpoint.roster,
        }
        terminal = {
            "head": digest(second_event),
            "count": 2,
            "database_digest": digest(destination.read_bytes()),
        }
        return self.lineage([self.fx.steps[0], step], terminal)

    def test_two_successive_signed_checkpoints_verified(self):
        a = self.second_step("a", "a" * 64)
        result = compare_verified_lineages(a, a)
        self.assertEqual(result["classification"], "MATCHING_VERIFIED_CHECKPOINT_HISTORY")
        self.assertEqual(result["shared_checkpoints"], 2)
        self.assertEqual(result["authorization"], "DENY")

    def test_verified_common_prefix_extension_not_fork(self):
        a = self.second_step("a", "a" * 64)
        old = self.lineage(self.fx.steps, self.fx.terminal)
        result = compare_verified_lineages(old, a)
        self.assertEqual(result["classification"], "VERIFIED_COMMON_PREFIX_EXTENSION")
        self.assertEqual(result["shared_checkpoints"], 1)

    def test_conflicting_second_successors_require_verified_fork(self):
        a = self.second_step("a", "a" * 64)
        b = self.second_step("b", "b" * 64)
        compared = compare_verified_lineages(a, b)
        self.assertEqual(compared["classification"], "CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS")
        self.assertEqual(compared["shared_checkpoints"], 1)
        self.assertNotEqual(compared["first_terminal_head"],
                            compared["second_terminal_head"])

    def test_forged_one_branch_witness_denied(self):
        a = self.second_step("a", "a" * 64)
        b = self.second_step("b", "b" * 64)
        tampered = json.loads(b["raw"])
        tampered["signatures"][next(iter(tampered["signatures"]))] = "AA=="
        b = {**b, "raw": serialize(tampered),
             "independent_succession_digest": digest(serialize(tampered))}
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_changed_second_branch_terminal_pin_denied(self):
        a = self.second_step("a", "a" * 64)
        b = self.second_step("b", "b" * 64)
        b = {**b, "externally_pinned_terminal": {
            **b["externally_pinned_terminal"], "head": ZERO}}
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_missing_second_historical_checkpoint_denied(self):
        a = self.second_step("a", "a" * 64)
        b = {**a, "steps": a["steps"][:1]}
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_changed_original_second_archive_denied(self):
        a = self.second_step("a", "a" * 64)
        changed = dict(a["steps"][1])
        changed["next_sources"] = []
        b = {**a, "steps": [a["steps"][0], changed]}
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_missing_one_independent_chain_pin_denied(self):
        a = self.second_step("a", "a" * 64)
        b = {**a, "independent_succession_digest": ZERO}
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_missing_source_fields_denied(self):
        a = self.second_step("a", "a" * 64)
        b = dict(a)
        b.pop("independently_trusted_witnesses")
        with self.assertRaises(EvidenceRejected):
            compare_verified_lineages(a, b)

    def test_comparison_does_not_change_original_registry_snapshots(self):
        a = self.second_step("a", "a" * 64)
        old = self.fx.fx.prior_path.read_bytes()
        checkpoint = self.fx.fx.next_path.read_bytes()
        compare_verified_lineages(a, a)
        self.assertEqual(self.fx.fx.prior_path.read_bytes(), old)
        self.assertEqual(self.fx.fx.next_path.read_bytes(), checkpoint)


if __name__ == "__main__":
    unittest.main()
