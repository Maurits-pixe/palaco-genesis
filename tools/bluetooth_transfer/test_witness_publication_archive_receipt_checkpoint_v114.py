"""v11.4 checkpoint and dual-governor roster transition negative regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_custody_journal_v113 import CustodyInspectionJournalTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_v114 import (
    create_checkpoint, verify_checkpoint, create_transition,
    verify_transition, roster_digest,
)


class IndependentCustodyCheckpointTests(unittest.TestCase):
    def setUp(self):
        fx = CustodyInspectionJournalTests(methodName="test_empty_genesis")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.witness = Ed25519PrivateKey.generate()
        self.raw = self.make_checkpoint()

    def make_checkpoint(self, prior=ZERO, revision=1):
        fx = self.fx
        return create_checkpoint(
            fx.path, fx.fx.bundle, fx.head, fx.fx.pin,
            fx.fx.exporter.public_key(), fx.fx.fx.roster, fx.fx.keys,
            revision, prior, self.witness)

    def verify(self, raw=None, prior=ZERO, expected_revision=1,
               pinned=None, witness=None):
        fx = self.fx
        original = self.raw if raw is None else raw
        return verify_checkpoint(
            original, fx.path, fx.fx.bundle, fx.head, fx.fx.pin,
            fx.fx.exporter.public_key(), fx.fx.fx.roster, fx.fx.keys,
            expected_revision, prior, digest(original) if pinned is None else pinned,
            self.witness.public_key() if witness is None else witness)

    def test_empty_checkpoint(self):
        self.assertEqual(self.verify()["cycles"], 0)
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_one_cycle_checkpoint(self):
        self.fx.head = self.fx.append()["latest_digest"]
        self.raw = self.make_checkpoint()
        self.assertEqual(self.verify()["cycles"], 1)

    def test_wrong_trusted_witness(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(witness=Ed25519PrivateKey.generate().public_key())

    def test_wrong_externally_pinned_checkpoint(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pinned=ZERO)

    def test_wrong_previous_checkpoint(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior="a" * 64)

    def test_wrong_roster_revision(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(expected_revision=2)

    def test_resigned_stale_checkpoint_after_new_inspection(self):
        stale = self.raw
        self.fx.head = self.fx.append()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=stale)

    def test_rewritten_history_denied(self):
        self.fx.head = self.fx.append()["latest_digest"]
        self.raw = self.make_checkpoint()
        with self.fx.path.open("rb+") as output:
            output.truncate(0)
        with self.assertRaises(Exception):
            self.verify()

    def test_modified_checkpoint_signature(self):
        doc = json.loads(self.raw)
        doc["signature"] = "AA=="
        changed = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=changed, pinned=digest(changed))

    def test_checkpoint_noncanonical(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


class CustodianRosterSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.old = {public_id(k.public_key()): k.public_key()
                    for k in (self.a, self.b)}
        self.new = {public_id(k.public_key()): k.public_key()
                    for k in (self.b, self.c)}
        self.old_governor = Ed25519PrivateKey.generate()
        self.new_governor = Ed25519PrivateKey.generate()
        self.old_hash = roster_digest(self.old)
        self.raw = create_transition(2, self.old_hash, self.old, self.new,
                                     self.old_governor, self.new_governor)

    def verify(self, raw=None, revision=2, previous=None, new=None,
               pinned=None, old_governor=None, new_governor=None):
        data = self.raw if raw is None else raw
        return verify_transition(
            data, revision, self.old_hash if previous is None else previous,
            self.old, self.new if new is None else new,
            self.old_governor.public_key() if old_governor is None else old_governor,
            self.new_governor.public_key() if new_governor is None else new_governor,
            digest(data) if pinned is None else pinned)

    def test_dual_signed_succession(self):
        self.assertEqual(self.verify()["roster_digest"], roster_digest(self.new))
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_stale_roster_revision(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(revision=3)

    def test_wrong_previous_roster_hash(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(previous=ZERO)

    def test_wrong_pinned_transition(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pinned=ZERO)

    def test_unapproved_successor_roster(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        changed = {public_id(self.b.public_key()): self.b.public_key(),
                   public_id(outsider): outsider}
        with self.assertRaises(EvidenceRejected):
            self.verify(new=changed)

    def test_unapproved_governor(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(new_governor=Ed25519PrivateKey.generate().public_key())

    def test_altered_signature(self):
        doc = json.loads(self.raw)
        doc["successor_signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc), pinned=digest(serialize(doc)))

    def test_removed_revocation_even_if_resigned(self):
        doc = json.loads(self.raw)
        doc["retired"] = []
        body = {k: v for k, v in doc.items()
                if k not in {"previous_signature", "successor_signature"}}
        import base64
        doc["previous_signature"] = base64.b64encode(
            self.old_governor.sign(serialize(body))).decode("ascii")
        doc["successor_signature"] = base64.b64encode(
            self.new_governor.sign(serialize(body))).decode("ascii")
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_untrusted_key_reuse_denied(self):
        with self.assertRaises(EvidenceRejected):
            create_transition(2, self.old_hash, self.old, self.new,
                              self.old_governor, self.old_governor)

    def test_unchanged_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            create_transition(2, self.old_hash, self.old, self.old,
                              self.old_governor, self.new_governor)


if __name__ == "__main__":
    unittest.main()
