"""PALACO v2.0 fork witness review regression tests (no grant on success)."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "fork_witnesses_v2_test", ROOT / "tools/review_session_fork_witnesses.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class IndependentForkWitnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.old = base / "old.db"
        self.a = base / "a.db"
        self.b = base / "b.db"
        self.op = self.build(self.old, [1])
        self.ap = self.build(self.a, [1, 2])
        self.bp = self.build(self.b, [1, 3])
        self.ae, self.ah = self.proof(self.ap)
        self.be, self.bh = self.proof(self.bp)
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.public = {
            "alice": self.keys[0].public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw).hex(),
            "bob": self.keys[1].public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw).hex(),
        }
        self.orgs = {"alice": "org-one", "bob": "org-two"}
        self.revoked = set()
        self.signatures = self.sign()

    def build(self, path, ids):
        prior = mod.fork.evidence.succession.ledger.GENESIS
        domain = mod.fork.evidence.succession.ledger.REVIEW_SESSION_LEDGER_DOMAIN
        with sqlite3.connect(path) as conn:
            conn.execute("""CREATE TABLE review_session_uses(
                sequence INTEGER PRIMARY KEY,
                review_session_id TEXT NOT NULL UNIQUE,
                session_commitment_sha256 TEXT NOT NULL,
                previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""")
            for n, value in enumerate(ids, 1):
                session = format(value, "064x")
                commitment = format(value + 100, "064x")
                raw = json.dumps([n, session, commitment, prior],
                                 separators=(",", ":"), allow_nan=False).encode()
                event = hashlib.sha256(domain + raw).hexdigest()
                conn.execute("INSERT INTO review_session_uses VALUES (?,?,?,?,?)",
                             (n, session, commitment, prior, event))
                prior = event
        return prior, len(ids)

    def proof(self, pin):
        ev = mod.fork.evidence
        raw = ev._canonical(ev._expected_record(
            self.op[0], self.op[1], pin[0], pin[1]))
        return raw, hashlib.sha256(ev.DOMAIN + raw).hexdigest()

    def sign(self):
        payload = mod._payload(
            *self.op, *self.ap, self.ah, *self.bp, self.bh)
        message = mod.DOMAIN + mod._canonical(payload)
        return [{"witness_id": who, "signature_hex": key.sign(message).hex()}
                for who, key in zip(("alice", "bob"), self.keys)]

    def check(self, signatures=None, keys=None, orgs=None, revoked=None, b_pin=None):
        bp = self.bp if b_pin is None else b_pin
        return mod.verify_independent_fork_witnesses(
            self.old, *self.op, self.a, *self.ap, self.ae, self.ah,
            self.b, *bp, self.be, self.bh,
            self.signatures if signatures is None else signatures,
            self.public if keys is None else keys,
            self.orgs if orgs is None else orgs,
            self.revoked if revoked is None else revoked)

    def test_two_independent_witnesses_verify_but_never_authorize(self):
        before = (self.old.read_bytes(), self.a.read_bytes(), self.b.read_bytes())
        out = self.check()
        self.assertTrue(out["fork_witness_valid"])
        self.assertTrue(out["conflicting_successors"])
        self.assertEqual(out["release_gate"], "HOLD")
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["witness_organization_count"], 2)
        self.assertEqual(before, (self.old.read_bytes(), self.a.read_bytes(), self.b.read_bytes()))

    def test_one_organization_denied(self):
        out = self.check(orgs={"alice": "same", "bob": "same"})
        self.assertEqual(out["reason"], "insufficient-independent-fork-witness-organizations")

    def test_revoked_or_duplicate_witness_denied(self):
        self.assertEqual(self.check(revoked={"alice"})["reason"],
                         "replayed-or-revoked-fork-witness")
        signatures = [self.signatures[0], self.signatures[0]]
        self.assertEqual(self.check(signatures=signatures)["reason"],
                         "replayed-or-revoked-fork-witness")

    def test_wrong_signature_and_missing_key_denied(self):
        forged = [dict(x) for x in self.signatures]
        forged[0]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(signatures=forged)["reason"],
                         "invalid-fork-witness-signature")
        self.assertEqual(self.check(keys={"alice": self.public["alice"]})["reason"],
                         "missing-authenticated-fork-witness-trust")

    def test_changed_fork_pin_denied_before_signature_verification(self):
        out = self.check(b_pin=("f" * 64, self.bp[1]))
        self.assertFalse(out["fork_witness_valid"])
        self.assertIn("unverified-or-nonconflicting", out["reason"])

    def test_identical_valid_successors_cannot_be_witnessed_as_conflict(self):
        self.b.unlink()
        self.bp = self.build(self.b, [1, 2])
        self.be, self.bh = self.proof(self.bp)
        self.signatures = self.sign()
        out = self.check()
        self.assertEqual(out["reason"],
                         "unverified-or-nonconflicting-fork-duplicate-successor-claim-not-independent")

    def test_same_public_key_under_two_witness_ids_denied(self):
        duplicate_keys = {"alice": self.public["alice"], "bob": self.public["alice"]}
        signed = [dict(x) for x in self.signatures]
        signed[1]["signature_hex"] = signed[0]["signature_hex"]
        result = self.check(signatures=signed, keys=duplicate_keys)
        self.assertEqual(result["reason"], "duplicate-fork-witness-public-key")

    def test_wrong_signature_types_fail_closed(self):
        out = self.check(signatures=[{"witness_id": "alice", "signature_hex": 42},
                                     self.signatures[1]])
        self.assertEqual(out["reason"], "invalid-fork-witness-entry")


if __name__ == "__main__":
    unittest.main()
