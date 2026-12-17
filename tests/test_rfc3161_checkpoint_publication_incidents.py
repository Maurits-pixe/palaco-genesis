"""v5.9 actual SQLite and Ed25519 publication and incident regressions."""
import importlib.util
import json
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("publication_incidents_v59", "tools/rfc3161_checkpoint_publication_incidents.py")
fixture = load("checkpoint_fixture_v58", "tests/test_rfc3161_retrieval_journal_checkpoints.py")


class PublicationIncidentTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.JournalCheckpointTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db = self.f.f.db + ".checkpoint-evidence"
        self.private = {sid: Ed25519PrivateKey.generate() for sid in ("archive-x", "archive-y")}
        self.keys = {sid: key.public_key().public_bytes_raw().hex()
                     for sid, key in self.private.items()}
        self.orgs = {sid: sid + "-org" for sid in self.keys}

    def args(self, cp, head=mod.GENESIS, count=0, nonce="a"*64, orgs=None, revoked=None):
        orgs = self.orgs if orgs is None else orgs
        revoked = set() if revoked is None else revoked
        roster = mod.checkpoint._roster(self.keys, orgs, revoked)
        pin = mod.remote._digest(mod.ROSTER_DOMAIN, roster)
        raw = mod.registry._canonical(mod._receipt(mod._envelope(cp), pin, nonce))
        return dict(path=self.db, head=head, count=count, checkpoint_inputs=cp,
                    archive_keys=self.keys, archive_organizations=orgs, revoked_archives=revoked,
                    expected_archive_pin=pin, publication_nonce=nonce,
                    archive_signatures={sid: k.sign(mod.ARCHIVE_DOMAIN + raw).hex()
                                        for sid, k in self.private.items()})

    def publish(self, cp, **kw):
        return mod.record_checkpoint_publication(**self.args(cp, **kw))

    def test_signed_publication_durable_and_auditable(self):
        out = self.publish(self.f.args(self.f.batch()))
        self.assertTrue(out["publication_receipts_recorded"], out["reason"])
        self.assertFalse(out["external_checkpoint_published"])
        self.assertFalse(out["authorization_granted"])
        audit = mod.audit_checkpoint_evidence(self.db, out["evidence_head_sha256"], 1)
        self.assertTrue(audit["evidence_journal_valid"], audit["reason"])
        self.assertEqual(audit["consumed_challenge_count"], 2)

    def test_nonce_reuse_and_successor(self):
        first = self.f.batch()
        cp = self.f.args(first)
        out = self.publish(cp)
        self.assertTrue(out["publication_receipts_recorded"], out["reason"])
        head = out["evidence_head_sha256"]
        second = self.f.batch(head=first["journal_head_sha256"], count=2)
        next_cp = self.f.args(second, prior_count=2, prior_head=first["journal_head_sha256"],
                             prior_checkpoint=cp["expected_checkpoint_sha256"], challenge="b"*64)
        self.assertFalse(self.publish(next_cp, head=head, count=1)["publication_receipts_recorded"])
        same_challenge = self.f.sign(dict(next_cp, challenge=cp["challenge"]))
        self.assertFalse(self.publish(same_challenge, head=head, count=1, nonce="c"*64)[
            "publication_receipts_recorded"])
        self.assertTrue(self.publish(next_cp, head=head, count=1, nonce="c"*64)[
            "publication_receipts_recorded"])

    def test_wrong_predecessor_and_stale_anchor_denied(self):
        first = self.f.batch()
        out = self.publish(self.f.args(first))
        self.assertTrue(out["publication_receipts_recorded"])
        second = self.f.batch(head=first["journal_head_sha256"], count=2)
        wrong = self.f.args(second, prior_count=2, prior_head=first["journal_head_sha256"],
                            prior_checkpoint="f"*64, challenge="b"*64)
        self.assertFalse(self.publish(wrong, head=out["evidence_head_sha256"], count=1,
                                      nonce="c"*64)["publication_receipts_recorded"])
        self.assertFalse(self.publish(wrong, nonce="c"*64)["publication_receipts_recorded"])

    def test_forgery_revocation_and_role_overlap(self):
        cp = self.f.args(self.f.batch())
        args = self.args(cp)
        args["archive_signatures"]["archive-x"] = "0"*128
        self.assertFalse(mod.record_checkpoint_publication(**args)["publication_receipts_recorded"])
        self.assertFalse(self.publish(cp, revoked={"archive-x"})["publication_receipts_recorded"])
        orgs = dict(self.orgs, **{"archive-x": self.f.orgs["witness-a"]})
        self.assertFalse(self.publish(cp, orgs=orgs)["publication_receipts_recorded"])

    def test_archive_pin_substitution(self):
        args = self.args(self.f.args(self.f.batch()))
        self.assertFalse(mod.record_checkpoint_publication(**dict(args,
            expected_archive_pin="f"*64))["publication_receipts_recorded"])

    def test_fork_persisted_deduplicated_and_frozen(self):
        left = self.f.args(self.f.batch())
        other = self.f.f.db + ".other"
        right = self.f.args(self.f.batch(path=other), path=other)
        out = mod.record_split_view_incident(self.db, mod.GENESIS, 0, left, right)
        self.assertTrue(out["split_view_incident_recorded"], out["reason"])
        head = out["evidence_head_sha256"]
        audit = mod.audit_checkpoint_evidence(self.db, head, 1)
        self.assertEqual(audit["incident_count"], 1)
        self.assertEqual(audit["frozen_journal_ids"], ["journal-one"])
        self.assertFalse(mod.record_split_view_incident(self.db, head, 1, right, left)[
            "split_view_incident_recorded"])
        self.assertFalse(self.publish(left, head=head, count=1)["publication_receipts_recorded"])

    def test_unequal_fork_suffix_replayed_and_tamper_denied(self):
        left = self.f.args(self.f.batch())
        other = self.f.f.db + ".other"
        first = self.f.batch(path=other)
        second = self.f.batch(path=other, head=first["journal_head_sha256"], count=2)
        right = self.f.args(second, path=other, mode="checkpoint")
        out = mod.record_split_view_incident(self.db, mod.GENESIS, 0, left, right)
        self.assertTrue(out["split_view_incident_recorded"], out["reason"])
        with sqlite3.connect(self.db) as conn:
            event = json.loads(conn.execute("SELECT raw FROM checkpoint_evidence").fetchone()[0])
        self.assertEqual(mod._fork(event)[0], "journal-one")
        next(s for s in event["suffixes"] if s)[0] = "00"
        with self.assertRaises(ValueError):
            mod._fork(event)

    def test_same_prefix_not_incident(self):
        cp = self.f.args(self.f.batch())
        self.assertFalse(mod.record_split_view_incident(self.db, mod.GENESIS, 0, cp, cp)[
            "split_view_incident_recorded"])

    def test_original_db_and_tampering_denied(self):
        cp = self.f.args(self.f.batch())
        self.assertFalse(mod.record_checkpoint_publication(**dict(self.args(cp),
            path=cp["path"]))["publication_receipts_recorded"])
        out = self.publish(cp)
        self.assertTrue(out["publication_receipts_recorded"])
        with sqlite3.connect(self.db) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM checkpoint_evidence")
            conn.execute("DROP TRIGGER evidence_no_update")
            conn.execute("UPDATE checkpoint_evidence SET raw=x'00'")
        self.assertFalse(mod.audit_checkpoint_evidence(self.db, out["evidence_head_sha256"], 1)[
            "evidence_journal_valid"])


if __name__ == "__main__":
    unittest.main()
