"""V1.9 fork detection regression suite; all verdicts preserve HOLD."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "palaco_fork_inspection_tests", ROOT / "tools/review_session_fork_inspection.py")
fork = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fork)
evidence = fork.evidence


class SessionForkInspectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.old = base / "old.db"
        self.a = base / "a.db"
        self.b = base / "b.db"
        self.old_pin = self.build(self.old, [1])
        self.a_pin = self.build(self.a, [1, 2])
        self.b_pin = self.build(self.b, [1, 3])
        self.a_e, self.a_hash = self.proof(self.a_pin)
        self.b_e, self.b_hash = self.proof(self.b_pin)

    def build(self, path, ids):
        previous = evidence.succession.ledger.GENESIS
        with sqlite3.connect(path) as conn:
            conn.execute("""CREATE TABLE review_session_uses(
                sequence INTEGER PRIMARY KEY,
                review_session_id TEXT NOT NULL UNIQUE,
                session_commitment_sha256 TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL)""")
            for number, item in enumerate(ids, 1):
                sid, commitment = format(item, "064x"), format(item + 10, "064x")
                raw = json.dumps([number, sid, commitment, previous],
                                 separators=(",", ":"), allow_nan=False).encode()
                head = hashlib.sha256(
                    evidence.succession.ledger.REVIEW_SESSION_LEDGER_DOMAIN + raw).hexdigest()
                conn.execute("INSERT INTO review_session_uses VALUES (?,?,?,?,?)",
                             (number, sid, commitment, previous, head))
                previous = head
        return previous, len(ids)

    def proof(self, pin):
        raw = evidence._canonical(evidence._expected_record(
            self.old_pin[0], self.old_pin[1], pin[0], pin[1]))
        return raw, hashlib.sha256(evidence.DOMAIN + raw).hexdigest()

    def inspect(self):
        return fork.inspect_competing_review_session_successors(
            self.old, *self.old_pin,
            self.a, *self.a_pin, self.a_e, self.a_hash,
            self.b, *self.b_pin, self.b_e, self.b_hash)

    def test_divergent_valid_successors_quarantined(self):
        outcome = self.inspect()
        self.assertTrue(outcome["fork_review_valid"])
        self.assertTrue(outcome["conflicting_successors"])
        self.assertEqual(outcome["release_gate"], "HOLD")
        self.assertFalse(outcome["authorization_granted"])

    def test_identical_successor_claim_not_independent(self):
        self.b.unlink()
        self.b_pin = self.build(self.b, [1, 2])
        self.b_e, self.b_hash = self.proof(self.b_pin)
        outcome = self.inspect()
        self.assertTrue(outcome["fork_review_valid"])
        self.assertFalse(outcome["conflicting_successors"])
        self.assertEqual(outcome["reason"], "duplicate-successor-claim-not-independent")

    def test_tampered_second_evidence_denied(self):
        self.b_hash = "f" * 64
        outcome = self.inspect()
        self.assertFalse(outcome["fork_review_valid"])
        self.assertTrue(outcome["reason"].startswith("candidate-b-"))

    def test_rewritten_candidate_history_denied(self):
        self.b.unlink()
        self.b_pin = self.build(self.b, [9, 3])
        self.b_e, self.b_hash = self.proof(self.b_pin)
        outcome = self.inspect()
        self.assertFalse(outcome["fork_review_valid"])
        self.assertIn("ledger-succession-", outcome["reason"])

    def test_alias_snapshots_rejected(self):
        result = fork.inspect_competing_review_session_successors(
            self.old, *self.old_pin,
            self.a, *self.a_pin, self.a_e, self.a_hash,
            self.a, *self.a_pin, self.a_e, self.a_hash)
        self.assertEqual(result["reason"], "distinct-predecessor-and-successor-files-required")


if __name__ == "__main__":
    unittest.main()
