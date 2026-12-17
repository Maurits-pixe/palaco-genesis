"""Regressions for read-only, strictly append-only review-session succession."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools" / "review_session_ledger_succession.py"
spec = importlib.util.spec_from_file_location("session_ledger_succession_tested", MODULE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class ReviewSessionLedgerSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.old = Path(self.temp.name) / "old.db"
        self.new = Path(self.temp.name) / "new.db"

    def make_db(self, path, ids):
        with sqlite3.connect(path) as conn:
            conn.execute("""CREATE TABLE review_session_uses(
                sequence INTEGER PRIMARY KEY,
                review_session_id TEXT NOT NULL UNIQUE,
                session_commitment_sha256 TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL)""")
            previous = mod.ledger.GENESIS
            for index, value in enumerate(ids, 1):
                session = format(value, "064x")
                commitment = format(value + 1000, "064x")
                encoded = json.dumps(
                    [index, session, commitment, previous],
                    separators=(",", ":"), allow_nan=False).encode("utf-8")
                head = hashlib.sha256(
                    mod.ledger.REVIEW_SESSION_LEDGER_DOMAIN + encoded).hexdigest()
                conn.execute("INSERT INTO review_session_uses VALUES (?,?,?,?,?)",
                             (index, session, commitment, previous, head))
                previous = head
        return previous, len(ids)

    def verify(self, old_pin, new_pin):
        return mod.verify_review_session_ledger_succession(
            self.old, *old_pin, self.new, *new_pin)

    def test_strict_append_only_succeeds_without_mutation(self):
        a = self.make_db(self.old, [1, 2])
        b = self.make_db(self.new, [1, 2, 3])
        before = (self.old.read_bytes(), self.new.read_bytes())
        result = self.verify(a, b)
        self.assertTrue(result["session_succession_valid"])
        self.assertEqual(result["added_sessions"], 1)
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(before, (self.old.read_bytes(), self.new.read_bytes()))

    def test_rewritten_history_denied_even_with_valid_rehashed_pins(self):
        a = self.make_db(self.old, [1, 2])
        b = self.make_db(self.new, [1, 9, 3])
        result = self.verify(a, b)
        self.assertFalse(result["session_succession_valid"])
        self.assertEqual(result["reason"], "review-session-succession-prefix-rewritten")

    def test_rollback_and_identical_history_denied(self):
        a = self.make_db(self.old, [1, 2])
        b = self.make_db(self.new, [1])
        self.assertEqual(self.verify(a, b)["reason"],
                         "review-session-succession-not-advancing")
        self.new.unlink()
        b = self.make_db(self.new, [1, 2])
        self.assertEqual(self.verify(a, b)["reason"],
                         "review-session-succession-not-advancing")

    def test_missing_or_untrusted_pins_denied(self):
        a = self.make_db(self.old, [1])
        b = self.make_db(self.new, [1, 2])
        self.assertEqual(self.verify(a, ("f" * 64, b[1]))["reason"],
                         "review-session-register-independent-pin-mismatch")
        self.assertEqual(self.verify(a, (b[0], True))["reason"],
                         "missing-independent-session-register-pins")

    def test_same_file_missing_file_and_corrupt_chain_denied(self):
        a = self.make_db(self.old, [1])
        b = self.make_db(self.new, [1, 2])
        result = mod.verify_review_session_ledger_succession(
            self.old, *a, self.old, *a)
        self.assertEqual(result["reason"], "distinct-review-session-snapshots-required")
        self.new.unlink()
        self.assertEqual(self.verify(a, b)["reason"], "missing-review-session-register")
        self.assertFalse(self.new.exists())
        b = self.make_db(self.new, [1, 2])
        with sqlite3.connect(self.new) as conn:
            conn.execute("UPDATE review_session_uses SET event_hash=? WHERE sequence=1",
                         ("a" * 64,))
        self.assertEqual(self.verify(a, b)["reason"],
                         "review-session-register-integrity-failed")


if __name__ == "__main__":
    unittest.main()
