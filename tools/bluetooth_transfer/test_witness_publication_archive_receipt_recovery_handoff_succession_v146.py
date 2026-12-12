"""v14.6 independently replayed checkpoint succession attestations."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_recovery_handoff_checkpoint_v145 import (
    DualRecipientRecoveryCheckpointTests,
)
from witness_publication_archive_receipt_recovery_handoff_succession_v146 import (
    create_succession, verify_succession,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class VerifiedRecoveryCheckpointSuccessionTests(unittest.TestCase):
    def setUp(self):
        fixture = DualRecipientRecoveryCheckpointTests(
            methodName="test_exact_signed_single_successor")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        self.witness_keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.witness_roster = {public_id(k.public_key()): k.public_key()
                               for k in self.witness_keys}
        self.steps = [{
            "raw": fixture.raw,
            "independent_checkpoint_digest": digest(fixture.raw),
            **fixture.args(),
            "independently_trusted_recipients": fixture.roster,
        }]
        self.genesis = {
            "head": ZERO, "count": 0,
            "database_digest": digest(fixture.prior_path.read_bytes())}
        self.terminal = {
            "head": digest(fixture.fx.raw), "count": 1,
            "database_digest": digest(fixture.next_path.read_bytes())}
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "steps": self.steps,
            "externally_pinned_genesis": self.genesis,
            "externally_pinned_terminal": self.terminal,
            "witnesses": self.witness_keys,
        }
        args.update(changes)
        return create_succession(**args)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = {
            "raw": signed, "independent_succession_digest": digest(signed),
            "steps": self.steps,
            "externally_pinned_genesis": self.genesis,
            "externally_pinned_terminal": self.terminal,
            "independently_trusted_witnesses": self.witness_roster,
        }
        args.update(changes)
        return verify_succession(**args)

    def test_exact_pinned_signed_succession(self):
        checked = self.verify()
        self.assertEqual(checked["checkpoints"], 1)
        self.assertEqual(checked["terminal_head"], digest(self.fx.fx.raw))
        self.assertEqual(checked["status"],
                         "VERIFIED_PINNED_RECOVERY_CHECKPOINT_SUCCESSION")
        self.assertEqual(checked["authorization"], "DENY")

    def test_repeatable_signed_succession(self):
        self.assertEqual(self.raw, self.sign())

    def test_exact_two_distinct_witness_signatures(self):
        self.assertEqual(set(json.loads(self.raw)["signatures"]),
                         set(self.witness_roster))

    def test_missing_independent_succession_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_succession_digest=ZERO)

    def test_wrong_external_genesis_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(externally_pinned_genesis={
                **self.genesis, "head": "f" * 64})

    def test_wrong_external_genesis_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(externally_pinned_genesis={
                **self.genesis, "database_digest": ZERO})

    def test_wrong_external_terminal_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(externally_pinned_terminal={
                **self.terminal, "head": ZERO})

    def test_wrong_external_terminal_database_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(externally_pinned_terminal={
                **self.terminal, "database_digest": ZERO})

    def test_wrong_external_terminal_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(externally_pinned_terminal={
                **self.terminal, "count": 2})

    def test_missing_original_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(steps=[])

    def test_repeated_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(steps=[self.steps[0], self.steps[0]])

    def test_changed_original_source_pin_denied(self):
        changed = dict(self.steps[0])
        changed["next_database_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(steps=[changed])

    def test_changed_original_recovery_archive_denied(self):
        changed = dict(self.steps[0])
        changed["next_sources"] = []
        with self.assertRaises(EvidenceRejected):
            self.verify(steps=[changed])

    def test_forged_one_succession_witness_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_missing_one_succession_witness_denied(self):
        doc = json.loads(self.raw)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_untrusted_witness_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.witness_roster)
        changed.pop(next(iter(changed)))
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_witnesses=changed)

    def test_duplicate_witness_signing_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(witnesses=(self.witness_keys[0], self.witness_keys[0]))

    def test_modified_historical_checkpoint_digest_denied(self):
        doc = json.loads(self.raw)
        doc["checkpoints"][0]["checkpoint_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_modified_terminal_pin_inside_manifest_denied(self):
        doc = json.loads(self.raw)
        doc["terminal_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_noncanonical_succession_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
