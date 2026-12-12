"""v6.0 transactional cross-writer fence and archive roster succession."""
import copy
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


mod = load("constitutional_v60", "tools/rfc3161_constitutional_checkpoint_authority.py")
fixture = load("publication_fixture_v59", "tests/test_rfc3161_checkpoint_publication_incidents.py")


class ConstitutionalTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.PublicationIncidentTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.path = self.f.f.f.db

    def freeze(self):
        first = self.f.f.batch()
        primary = self.f.f.args(first)
        other = self.path + ".other"
        competing = self.f.f.args(self.f.f.batch(path=other), path=other)
        out = mod.enforce_constitutional_quarantine(self.path, mod.evidence.GENESIS, 0,
                                                    primary, competing)
        self.assertTrue(out["constitutional_quarantine_valid"], out["reason"])
        return first, out, primary, competing

    def test_atomic_freeze_and_read_only_audit(self):
        first, out, _, _ = self.freeze()
        audit = mod.audit_constitutional_quarantine(self.path, out["evidence_head_sha256"], 1,
                                  first["journal_head_sha256"], 2)
        self.assertTrue(audit["constitutional_quarantine_valid"], audit["reason"])
        self.assertFalse(audit["authorization_granted"])
        self.assertEqual(audit["frozen_journal_ids"], ["journal-one"])

    def test_legacy_retrieval_denied_before_network(self):
        first, _, _, _ = self.freeze()
        legacy = mod.journal
        fixture_remote = self.f.f.f.f
        with patch.object(legacy.remote, "_retrieve") as fetch:
            result = legacy.retrieve_and_record(self.path, first["journal_head_sha256"], 2,
                       fixture_remote.args, fixture_remote.endpoints, fixture_remote.pin)
            self.assertFalse(result["durable_retrieval_verified"])
            fetch.assert_not_called()

    def test_legacy_publication_denied_even_different_identity(self):
        _, out, _, competing = self.freeze()
        cp = self.f.f.sign(dict(competing, journal_id="other-journal"))
        args = self.f.args(cp, head=out["evidence_head_sha256"], count=1)
        args["path"] = self.path
        self.assertFalse(mod.evidence.record_checkpoint_publication(**args)[
            "publication_receipts_recorded"])

    def test_direct_sql_insert_denied_for_both_tables(self):
        first, out, _, _ = self.freeze()
        with sqlite3.connect(self.path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO retrieval_events VALUES(3,?,?,?)",
                             (first["journal_head_sha256"], b"{}", "f"*64))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO checkpoint_evidence VALUES(2,?,?,?)",
                             (out["evidence_head_sha256"], b'{"kind":"publication"}', "f"*64))

    def test_fence_removal_detected(self):
        first, out, _, _ = self.freeze()
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TRIGGER constitutional_retrieval_fence")
        self.assertFalse(mod.audit_constitutional_quarantine(self.path,
            out["evidence_head_sha256"], 1, first["journal_head_sha256"], 2)[
                "constitutional_quarantine_valid"])

    def test_same_view_no_freeze(self):
        first = self.f.f.batch()
        cp = self.f.f.args(first)
        self.assertFalse(mod.enforce_constitutional_quarantine(self.path,
            mod.evidence.GENESIS, 0, cp, cp)["constitutional_quarantine_valid"])
        with sqlite3.connect(self.path) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name=?",
                                ("constitutional_retrieval_fence",)).fetchone())

    def test_stale_primary_anchor_no_freeze(self):
        first = self.f.f.batch()
        cp = self.f.f.args(first)
        other = self.path + ".other"
        rival = self.f.f.args(self.f.f.batch(path=other), path=other)
        self.f.f.batch(head=first["journal_head_sha256"], count=2)
        self.assertFalse(mod.enforce_constitutional_quarantine(self.path,
            mod.evidence.GENESIS, 0, cp, rival)["constitutional_quarantine_valid"])

    def roster(self):
        private = {sid: Ed25519PrivateKey.generate() for sid in ("a-one", "b-two", "c-three")}
        old = {"revision": 1, "previous_sha256": "0"*64,
               "members": {sid: {"key": k.public_key().public_bytes_raw().hex(),
                                "organization": sid+"-org"}
                           for sid,k in private.items() if sid != "c-three"},
               "revoked": []}
        old_pin = mod.remote._digest(mod.ROSTER_DOMAIN, old)
        new = copy.deepcopy(old)
        new.update(revision=2, previous_sha256=old_pin)
        new["members"]["c-three"] = {"key": private["c-three"].public_key().public_bytes_raw().hex(),
                                     "organization": "c-three-org"}
        new["revoked"] = ["a-one"]
        return private, old, new, old_pin

    def transition(self, private, old, new, old_pin):
        new_pin = mod.remote._digest(mod.ROSTER_DOMAIN, new)
        raw = mod.registry._canonical(mod._transition(old_pin, new_pin,
            old["revision"], new["revision"], "e"*64))
        sign = lambda ids: {sid: private[sid].sign(mod.TRANSITION_DOMAIN + raw).hex()
                            for sid in ids}
        return dict(previous=old, successor=new, previous_pin=old_pin,
                    successor_pin=new_pin, challenge="e"*64,
                    old_signatures=sign(("a-one","b-two")),
                    new_signatures=sign(("b-two","c-three")))

    def test_dual_quorum_roster_transition(self):
        args = self.transition(*self.roster())
        out = mod.verify_historical_archive_roster_succession(**args)
        self.assertTrue(out["roster_succession_valid"], out["reason"])
        self.assertFalse(out["authorization_granted"])

    def test_roster_forgery_revoked_signer_and_pin_denied(self):
        args = self.transition(*self.roster())
        for kw in ({"challenge":"f"*64}, {"successor_pin":"f"*64},
                   {"new_signatures":dict(args["old_signatures"])},
                   {"old_signatures":dict(args["old_signatures"], **{"a-one":"0"*128})}):
            self.assertFalse(mod.verify_historical_archive_roster_succession(**dict(args,**kw))[
                "roster_succession_valid"])

    def test_historical_reassignment_and_revision_gap_denied(self):
        private, old, new, pin = self.roster()
        new["members"]["a-one"]["organization"] = "rewritten-org"
        self.assertFalse(mod.verify_historical_archive_roster_succession(
            **self.transition(private, old, new, pin))["roster_succession_valid"])
        private, old, new, pin = self.roster()
        new["revision"] += 1
        self.assertFalse(mod.verify_historical_archive_roster_succession(
            **self.transition(private, old, new, pin))["roster_succession_valid"])


if __name__ == "__main__":
    unittest.main()
