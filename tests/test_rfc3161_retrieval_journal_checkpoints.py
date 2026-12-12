"""v5.8 real signed checkpoint, crash gap and split-view regressions."""
import copy
import hashlib
import importlib.util
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("checkpoint_v58", "tools/rfc3161_retrieval_journal_checkpoints.py")
fixture = load("retrieval_fixture_v57", "tests/test_rfc3161_durable_remote_replica_evidence.py")


class JournalCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.DurableRetrievalTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.private = {sid: Ed25519PrivateKey.generate() for sid in ("witness-a", "witness-b")}
        self.keys = {sid: key.public_key().public_bytes_raw().hex()
                     for sid, key in self.private.items()}
        self.orgs = {sid: sid + "-org" for sid in self.keys}

    def batch(self, path=None, head=mod.journal.GENESIS, count=0):
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.f.response):
            out = mod.journal.retrieve_and_record(path or self.f.db, head, count,
                self.f.f.args, self.f.f.endpoints, self.f.f.pin)
        self.assertTrue(out["durable_retrieval_verified"], out["reason"])
        return out

    def sign(self, args):
        args = dict(args)
        audit = mod.journal.audit_retrieval_journal(args["path"], args["head"], args["count"])
        self.assertTrue(audit["retrieval_journal_valid"], audit["reason"])
        args["roster_pin"] = mod.remote._digest(mod.ROSTER_DOMAIN,
            mod._roster(args["keys"], args["organizations"], args["revoked"]))
        raw = mod.registry._canonical(mod._claim(
            args["journal_id"], args["prior_checkpoint"], args["prior_head"],
            args["prior_count"], args["head"], args["count"],
            audit["pending_reservation_sha256"], audit["consumed_nonce_count"],
            audit["verified_batch_count"], args["roster_pin"], args["challenge"], args["mode"]))
        args.update(raw_statement=raw,
            expected_checkpoint_sha256=hashlib.sha256(mod.DOMAIN + raw).hexdigest(),
            signatures={sid: key.sign(mod.DOMAIN + raw).hex()
                        for sid, key in self.private.items()})
        return args

    def args(self, out, **kw):
        args = dict(path=self.f.db, journal_id="journal-one", prior_checkpoint="d"*64,
                    prior_head=mod.journal.GENESIS, prior_count=0,
                    head=out["journal_head_sha256"], count=out["journal_event_count"],
                    challenge="e"*64, mode="crash-reconcile",
                    keys=self.keys, organizations=self.orgs, revoked=set())
        args.update(kw)
        return self.sign(args)

    def verify(self, args, **kw):
        return mod.verify_retrieval_journal_checkpoint(**dict(args, **kw))

    def test_signed_crash_reconciliation_stays_hold(self):
        out = self.verify(self.args(self.batch()))
        self.assertTrue(out["crash_reconciliation_valid"], out["reason"])
        self.assertEqual(out["consumed_nonce_count"], 2)
        self.assertEqual(out["verified_batch_count"], 1)
        self.assertFalse(out["external_checkpoint_published"])
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["durable_retrieval_verified"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_checkpoint_successor_preserves_verified_prefix(self):
        first = self.batch()
        a = self.args(first)
        self.assertTrue(self.verify(a)["retrieval_checkpoint_valid"])
        second = self.batch(head=first["journal_head_sha256"], count=2)
        b = self.args(second, prior_count=2, prior_head=first["journal_head_sha256"],
                      prior_checkpoint=a["expected_checkpoint_sha256"])
        self.assertTrue(self.verify(b)["retrieval_checkpoint_valid"])
        self.assertFalse(self.verify(a)["retrieval_checkpoint_valid"])
        wrong = self.sign(dict(b, prior_head="a"*64))
        self.assertEqual(self.verify(wrong)["reason"], "prior-anchor-not-in-verified-journal-prefix")

    def test_prior_pin_nonce_and_digest_substitution(self):
        args = self.args(self.batch())
        for field in ("prior_checkpoint", "challenge", "roster_pin", "expected_checkpoint_sha256"):
            self.assertFalse(self.verify(args, **{field: "f"*64})["retrieval_checkpoint_valid"])

    def test_forgery_revocation_and_role_overlap(self):
        args = self.args(self.batch())
        self.assertFalse(self.verify(args, signatures=dict(args["signatures"],
            **{"witness-a": "0"*128}))["retrieval_checkpoint_valid"])
        revoked = self.sign(dict(args, revoked={"witness-a"}))
        self.assertFalse(self.verify(revoked)["retrieval_checkpoint_valid"])
        orgs = dict(self.orgs, **{"witness-a": self.f.f.args["replica_organizations"]["replica-a"]})
        self.assertEqual(self.verify(self.sign(dict(args, organizations=orgs)))["reason"],
                         "nonindependent-or-revoked-checkpoint-witness")

    def test_signed_interrupted_reservation_remains_pending(self):
        with patch.object(mod.remote, "_retrieve", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                mod.journal.retrieve_and_record(self.f.db, mod.journal.GENESIS, 0,
                    self.f.f.args, self.f.f.endpoints, self.f.f.pin)
        with sqlite3.connect(self.f.db) as conn:
            head = conn.execute("SELECT digest FROM retrieval_events").fetchone()[0]
        out = self.verify(self.args({"journal_head_sha256": head, "journal_event_count": 1}))
        self.assertTrue(out["crash_reconciliation_valid"], out["reason"])
        self.assertEqual(out["pending_reservation_sha256"], head)
        self.assertEqual(out["verified_batch_count"], 0)

    def test_crash_gap_bounded_normal_checkpoint_allowed(self):
        first = self.batch()
        second = self.batch(head=first["journal_head_sha256"], count=2)
        args = self.args(second)
        self.assertFalse(self.verify(args)["retrieval_checkpoint_valid"])
        normal = self.sign(dict(args, mode="checkpoint"))
        out = self.verify(normal)
        self.assertTrue(out["retrieval_checkpoint_valid"], out["reason"])
        self.assertFalse(out["crash_reconciliation_valid"])

    def test_signed_divergent_views_detected(self):
        left = self.args(self.batch())
        other = self.f.db + ".other"
        right = self.args(self.batch(path=other), path=other)
        self.assertTrue(self.verify(right)["retrieval_checkpoint_valid"])
        out = mod.inspect_retrieval_checkpoint_split_view(left, right)
        self.assertTrue(out["split_view_detected"], out["reason"])
        self.assertEqual(out["divergence_event_index"], 1)
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(mod.inspect_retrieval_checkpoint_split_view(
            left, self.sign(dict(right, journal_id="unrelated")))["split_view_detected"])

    def test_valid_prefix_extension_not_a_fork(self):
        first = self.batch()
        other = self.f.db + ".prefix"
        with sqlite3.connect(self.f.db) as src, sqlite3.connect(other) as dest:
            src.backup(dest)
        left = self.args(first, path=other, mode="checkpoint")
        second = self.batch(head=first["journal_head_sha256"], count=2)
        right = self.args(second, mode="checkpoint")
        out = mod.inspect_retrieval_checkpoint_split_view(left, right)
        self.assertFalse(out["split_view_detected"])
        self.assertEqual(out["reason"], "same-journal-prefix-no-proven-split-view")

    def test_tampered_database_rejected_even_with_valid_signatures(self):
        args = self.args(self.batch())
        with sqlite3.connect(self.f.db) as conn:
            conn.execute("DROP TRIGGER retrieval_no_update")
            conn.execute("UPDATE retrieval_events SET raw=x'00' WHERE seq=1")
        self.assertFalse(self.verify(args)["retrieval_checkpoint_valid"])


if __name__ == "__main__":
    unittest.main()
