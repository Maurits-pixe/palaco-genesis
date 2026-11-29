"""v7.6 durable local custody journal negative regressions."""
import sqlite3
import unittest
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from witness_checkpoint_v70 import sign as sign_genesis
from witness_multigeneration_v73 import digest, initialize as initialize_history
from witness_continuity_v63 import public_id
from pathlib import Path

from test_witness_recovery_v74 import RecoveryTests
from verify_scm_ci_incident import EvidenceRejected
from witness_custody_store_v75 import deposit
from witness_recovery_v74 import sign_receipt
from witness_custody_journal_v76 import ZERO, initialize, inspect, append


class CustodyJournalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.register = Path(temporary.name) / "register.sqlite3"
        self.signer = Ed25519PrivateKey.generate()
        self.initial = {"sequence": 1, "head": "b" * 64, "root_id": "a" * 64}
        self.genesis = sign_genesis(self.initial, self.signer)
        self.genesis_digest = digest(self.genesis)
        initialize_history(self.register, self.genesis, self.signer.public_key(),
                           self.genesis_digest)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.custodians = {public_id(k.public_key()): k.public_key()
                          for k in self.keys}
        self.current = self.initial
        self.raw = self.genesis
        self.digest = self.genesis_digest
        self.generation = 0
        self.journal = self.register.parent / "custody-journal.sqlite3"
        initialize(self.journal)
        self.anchor = ZERO
        self.roots = self.new_roots(1)
        self.external = self.genesis_digest

    def new_roots(self, generation):
        roots = tuple(self.register.parent / f"generation-{generation}-custodian-{i}"
                      for i in range(3))
        for root in roots:
            root.mkdir()
        return roots

    def stage(self, head, signers=(0, 1)):
        previous = RecoveryTests.next(self, head)
        for i in signers:
            deposit(self.roots[i], sign_receipt(
                self.generation, previous, self.digest, self.current, self.keys[i]))
        return previous

    def record(self):
        result = append(self.journal, self.anchor, self.register,
                        self.signer.public_key(), self.genesis_digest,
                        self.external, self.roots, self.custodians)
        self.anchor = result["latest_digest"]
        return result

    def test_initial_journal(self):
        self.assertEqual(inspect(self.journal, ZERO, self.custodians)["ordinal"], 0)

    def test_one_verified_receipt_group(self):
        self.stage("c")
        self.assertEqual(self.record()["authorization"], "DENY")
        self.assertEqual(inspect(self.journal, self.anchor,
                                 self.custodians)["ordinal"], 1)

    def test_two_generation_history(self):
        self.stage("c")
        self.record()
        self.external = self.digest  # Caller simulates independent publication.
        self.roots = self.new_roots(2)
        self.stage("d")
        self.record()
        result = inspect(self.journal, self.anchor, self.custodians)
        self.assertEqual(result["ordinal"], 2)
        self.assertEqual(result["generation"], 2)

    def test_replay_same_group_denied(self):
        self.stage("c")
        self.record()
        with self.assertRaises(EvidenceRejected):
            append(self.journal, ZERO, self.register, self.signer.public_key(),
                   self.genesis_digest, self.external, self.roots, self.custodians)

    def test_missing_custodian_denied(self):
        self.stage("c", (0,))
        with self.assertRaises(EvidenceRejected):
            self.record()

    def test_mutated_journal_entry_denied(self):
        self.stage("c")
        self.record()
        with sqlite3.connect(self.journal) as con:
            con.execute("UPDATE entries SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            inspect(self.journal, self.anchor, self.custodians)

    def test_deleted_journal_entry_denied(self):
        self.stage("c")
        self.record()
        with sqlite3.connect(self.journal) as con:
            con.execute("DELETE FROM entries")
        with self.assertRaises(EvidenceRejected):
            inspect(self.journal, self.anchor, self.custodians)

    def test_wrong_external_anchor_denied(self):
        self.stage("c")
        self.record()
        with self.assertRaises(EvidenceRejected):
            inspect(self.journal, ZERO, self.custodians)

    def test_wrong_external_checkpoint_denied(self):
        self.stage("c")
        with self.assertRaises(EvidenceRejected):
            append(self.journal, self.anchor, self.register,
                   self.signer.public_key(), self.genesis_digest,
                   "f" * 64, self.roots, self.custodians)

    def test_duplicate_record_denied_after_anchor_advance(self):
        self.stage("c")
        self.record()
        with self.assertRaises(EvidenceRejected):
            append(self.journal, self.anchor, self.register,
                   self.signer.public_key(), self.genesis_digest,
                   self.external, self.roots, self.custodians)

    def test_untrusted_roster_denied(self):
        self.stage("c")
        self.record()
        new_roster = dict(self.custodians)
        first = next(iter(new_roster))
        new_roster.pop(first)
        with self.assertRaises(EvidenceRejected):
            inspect(self.journal, self.anchor, new_roster)

    def test_no_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.journal)

    def test_tampered_historical_receipt_denied(self):
        self.stage("c")
        self.record()
        with sqlite3.connect(self.journal) as con:
            row = con.execute("SELECT payload FROM entries WHERE ordinal=1").fetchone()[0]
            import json
            from witness_continuity_v63 import serialize
            doc = json.loads(row)
            doc["receipts"][0] = "AA=="
            changed = serialize(doc)
            from witness_custody_journal_v76 import sha
            con.execute("UPDATE entries SET payload=?,digest=?",
                        (changed, sha(changed)))
        with self.assertRaises(EvidenceRejected):
            inspect(self.journal, sha(changed), self.custodians)


if __name__ == "__main__":
    unittest.main()
