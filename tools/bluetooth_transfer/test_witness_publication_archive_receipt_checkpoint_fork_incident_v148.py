"""v14.8 signed incident proof for two genuinely verified checkpoint forks."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_lineage_compare_v147 import (
    VerifiedMultiStepCheckpointLineageTests,
)
from witness_publication_archive_receipt_checkpoint_fork_incident_v148 import (
    create_incident, verify_incident,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "f" * 64


class SignedVerifiedForkIncidentTests(unittest.TestCase):
    def setUp(self):
        fx = VerifiedMultiStepCheckpointLineageTests(
            methodName="test_conflicting_second_successors_require_verified_fork")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.first = fx.second_step("a", "a" * 64)
        self.second = fx.second_step("b", "b" * 64)
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.raw = self.sign()

    def sign(self, **changes):
        args = dict(first=self.first, second=self.second,
                    nonce=NONCE, witnesses=self.keys)
        args.update(changes)
        return create_incident(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = dict(raw=signed, independent_incident_digest=digest(signed),
                    first=self.first, second=self.second, nonce=NONCE,
                    independently_trusted_witnesses=self.roster)
        args.update(changes)
        return verify_incident(**args)

    def test_signed_real_fork_incident(self):
        result = self.verify()
        self.assertEqual(
            result["status"], "VERIFIED_PINNED_DUAL_WITNESS_CHECKPOINT_FORK_INCIDENT")
        self.assertEqual(result["shared_checkpoints"], 1)
        self.assertNotEqual(result["first_successor_head"],
                            result["second_successor_head"])
        self.assertEqual(result["authorization"], "DENY")

    def test_deterministic_signed_incident(self):
        self.assertEqual(self.raw, self.sign())

    def test_two_distinct_incident_witnesses(self):
        self.assertEqual(set(json.loads(self.raw)["signatures"]), set(self.roster))

    def test_identical_histories_do_not_create_incident(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(second=self.first)

    def test_genuine_common_prefix_extension_not_incident(self):
        old = self.fx.lineage(self.fx.fx.steps, self.fx.fx.terminal)
        with self.assertRaises(EvidenceRejected):
            self.sign(second=old)

    def test_missing_independent_incident_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_incident_digest=ZERO)

    def test_wrong_incident_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_reversed_original_branch_order_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(first=self.second, second=self.first)

    def test_missing_second_signed_succession_denied(self):
        changed = dict(self.second)
        changed["raw"] = b""
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_changed_original_second_history_pin_denied(self):
        changed = dict(self.second)
        changed["independent_succession_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_replaced_second_historical_step_denied(self):
        changed = dict(self.second)
        changed["steps"] = changed["steps"][:1]
        with self.assertRaises(EvidenceRejected):
            self.verify(second=changed)

    def test_forged_one_incident_witness_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_missing_one_incident_witness_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_untrusted_incident_witness_denied(self):
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        outsider = Ed25519PrivateKey.generate().public_key()
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_witnesses=changed)

    def test_duplicate_incident_witness_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(witnesses=(self.keys[0], self.keys[0]))

    def test_mutated_shared_predecessor_denied(self):
        doc = json.loads(self.raw)
        doc["shared_predecessor_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_mutated_second_successor_denied(self):
        doc = json.loads(self.raw)
        doc["second_successor_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_mutated_classification_denied(self):
        doc = json.loads(self.raw)
        doc["classification"] = "MATCHING_VERIFIED_CHECKPOINT_HISTORY"
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_noncanonical_signed_incident_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
