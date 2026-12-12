"""Negative and positive regression coverage for v1.8 succession evidence."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "session_succession_evidence_v18", ROOT / "tools/review_session_succession_evidence.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class PinnedSessionSuccessionEvidenceTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.old = Path(work.name) / "old.db"
        self.new = Path(work.name) / "new.db"
        self.old_pin = self.build(self.old, [1])
        self.new_pin = self.build(self.new, [1, 2])
        self.evidence = self.make_evidence(self.old_pin, self.new_pin)
        self.pin = hashlib.sha256(mod.DOMAIN + self.evidence).hexdigest()

    def build(self, path, ids):
        previous = mod.succession.ledger.GENESIS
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
                    mod.succession.ledger.REVIEW_SESSION_LEDGER_DOMAIN + raw).hexdigest()
                conn.execute("INSERT INTO review_session_uses VALUES (?,?,?,?,?)",
                             (number, sid, commitment, previous, head))
                previous = head
        return previous, len(ids)

    def make_evidence(self, a, b):
        record = mod._expected_record(a[0], a[1], b[0], b[1])
        return mod._canonical(record)

    def check(self, evidence="DEFAULT", pin=None, old_pin=None, new_pin=None):
        a = self.old_pin if old_pin is None else old_pin
        b = self.new_pin if new_pin is None else new_pin
        return mod.verify_pinned_review_session_succession_evidence(
            self.old, *a, self.new, *b,
            self.evidence if evidence == "DEFAULT" else evidence,
            self.pin if pin is None else pin)

    def test_pinned_valid_transition_preserves_files_and_hold(self):
        original = (self.old.read_bytes(), self.new.read_bytes())
        outcome = self.check()
        self.assertTrue(outcome["succession_evidence_valid"])
        self.assertEqual(outcome["added_sessions"], 1)
        self.assertEqual(outcome["release_gate"], "HOLD")
        self.assertFalse(outcome["authorization_granted"])
        self.assertEqual(original, (self.old.read_bytes(), self.new.read_bytes()))

    def test_wrong_external_digest_and_absent_pin_denied(self):
        self.assertEqual(self.check(pin="f" * 64)["reason"],
                         "independent-succession-evidence-pin-mismatch")
        self.assertEqual(self.check(pin="")["reason"],
                         "missing-independent-succession-evidence-pin")

    def test_modified_evidence_with_rehashed_digest_cannot_change_transition(self):
        forged = self.make_evidence(self.old_pin, ("b" * 64, 2))
        forged_pin = hashlib.sha256(mod.DOMAIN + forged).hexdigest()
        self.assertEqual(self.check(evidence=forged, pin=forged_pin)["reason"],
                         "succession-evidence-transition-mismatch")

    def test_json_duplicate_keys_extra_fields_and_noncanonical_form_denied(self):
        noncanonical = json.dumps(json.loads(self.evidence)).encode()
        self.assertEqual(self.check(evidence=noncanonical)["reason"],
                         "noncanonical-succession-evidence")
        duplicate = self.evidence[:-1] + b',"schema_version":"1.8.0"}'
        self.assertEqual(self.check(evidence=duplicate)["reason"],
                         "noncanonical-succession-evidence")
        extra = dict(json.loads(self.evidence))
        extra["authorized"] = True
        self.assertEqual(self.check(evidence=mod._canonical(extra))["reason"],
                         "invalid-succession-evidence-fields")

    def test_bad_bytes_oversize_and_invalid_json_fail_closed(self):
        for evidence in (None, b"", b"x" * 4097):
            self.assertEqual(self.check(evidence=evidence)["reason"],
                             "invalid-succession-evidence-byte-budget")
        self.assertEqual(self.check(evidence=bytes([255]))["reason"],
                         "invalid-succession-evidence-encoding")

    def test_ledger_tampering_denied_even_with_matching_evidence_pin(self):
        with sqlite3.connect(self.new) as conn:
            conn.execute("UPDATE review_session_uses SET event_hash=? WHERE sequence=1",
                         ("a" * 64,))
        result = self.check()
        self.assertFalse(result["succession_evidence_valid"])
        self.assertIn("ledger-succession-", result["reason"])


if __name__ == "__main__":
    unittest.main()
