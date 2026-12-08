"""v5.7 durable reservation, receipt audit and interruption regressions."""
import importlib.util
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("durable_remote_v57", "tools/rfc3161_durable_remote_replica_evidence.py")
fixture = load("remote_fixture_v56", "tests/test_rfc3161_authenticated_replica_recovery_extension.py")


class DurableRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.AuthenticatedReplicaExtensionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db = str(Path(self.f.f.f.f.temp.name) / "retrieval.sqlite")

    def retrieve(self, head=mod.GENESIS, count=0):
        return mod.retrieve_and_record(self.db, head, count,
            self.f.args, self.f.endpoints, self.f.pin)

    def audit(self, head, count):
        return mod.audit_retrieval_journal(self.db, head, count)

    def test_receipts_durable_and_auditable(self):
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.response):
            out = self.retrieve()
        self.assertTrue(out["durable_retrieval_verified"], out["reason"])
        self.assertEqual(out["journal_event_count"], 2)
        self.assertFalse(out["authorization_granted"])
        audit = self.audit(out["journal_head_sha256"], 2)
        self.assertTrue(audit["retrieval_journal_valid"], audit["reason"])
        self.assertEqual(audit["verified_batch_count"], 1)
        self.assertEqual(audit["consumed_nonce_count"], 2)
        self.assertFalse(audit["durable_retrieval_verified"])

    def test_nonce_replay_rejected_before_network(self):
        with patch.object(mod.remote.secrets, "token_hex", side_effect=["a"*64, "b"*64]*2):
            with patch.object(mod.remote, "_retrieve", side_effect=self.f.response) as fetch:
                first = self.retrieve()
                self.assertTrue(first["durable_retrieval_verified"], first["reason"])
                second = self.retrieve(first["journal_head_sha256"], 2)
                self.assertFalse(second["retrieval_journal_valid"])
                self.assertEqual(fetch.call_count, 2)

    def test_failed_transport_consumes_nonces_without_receipts(self):
        with patch.object(mod.remote, "_retrieve", side_effect=OSError("offline")):
            out = self.retrieve()
        self.assertTrue(out["retrieval_journal_valid"], out["reason"])
        self.assertFalse(out["durable_retrieval_verified"])
        audit = self.audit(out["journal_head_sha256"], 2)
        self.assertEqual(audit["consumed_nonce_count"], 2)
        self.assertEqual(audit["verified_batch_count"], 0)

    def test_interruption_abandon_then_new_batch(self):
        with patch.object(mod.remote, "_retrieve", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.retrieve()
        with sqlite3.connect(self.db) as conn:
            head = conn.execute("SELECT digest FROM retrieval_events").fetchone()[0]
        self.assertEqual(self.audit(head, 1)["pending_reservation_sha256"], head)
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.response) as fetch:
            self.assertFalse(self.retrieve(head, 1)["retrieval_journal_valid"])
            fetch.assert_not_called()
            abandoned = mod.abandon_interrupted_retrieval(self.db, head, 1)
            self.assertTrue(abandoned["retrieval_journal_valid"])
            self.assertFalse(abandoned["durable_retrieval_verified"])
            self.assertFalse(mod._finish(self.db, head, 1, "failed", {})["retrieval_journal_valid"])
            out = self.retrieve(abandoned["journal_head_sha256"], 2)
        self.assertTrue(out["durable_retrieval_verified"], out["reason"])
        self.assertEqual(self.audit(out["journal_head_sha256"], 4)["consumed_nonce_count"], 4)

    def test_stale_anchor_rejected_without_transport(self):
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.response) as fetch:
            out = self.retrieve()
            self.assertTrue(out["durable_retrieval_verified"], out["reason"])
            self.assertFalse(self.retrieve()["retrieval_journal_valid"])
            self.assertEqual(fetch.call_count, 2)
        self.assertFalse(self.audit(mod.GENESIS, 0)["retrieval_journal_valid"])

    def test_immutable_events_and_privileged_tamper_detected(self):
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.response):
            out = self.retrieve()
        self.assertTrue(out["durable_retrieval_verified"], out["reason"])
        with sqlite3.connect(self.db) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM retrieval_events")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE retrieval_events SET raw=x'00'")
            conn.execute("DROP TRIGGER retrieval_no_update")
            conn.execute("UPDATE retrieval_events SET raw=x'00' WHERE seq=2")
        self.assertFalse(self.audit(out["journal_head_sha256"], 2)["retrieval_journal_valid"])

    def test_concurrent_same_anchor_only_one_batch(self):
        # Pre-initialize the journal to isolate transactional CAS from schema setup.
        conn = mod._open(self.db, True)
        conn.execute("COMMIT")
        conn.close()
        with patch.object(mod.remote, "_retrieve", side_effect=self.f.response) as fetch:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: self.retrieve(), range(2)))
        self.assertEqual(sum(r["durable_retrieval_verified"] for r in results), 1)
        self.assertEqual(fetch.call_count, 2)

    def test_wrong_policy_pin_never_contacts_transport(self):
        with patch.object(mod.remote, "_retrieve") as fetch:
            out = mod.retrieve_and_record(self.db, mod.GENESIS, 0,
                    self.f.args, self.f.endpoints, "f"*64)
            self.assertFalse(out["retrieval_journal_valid"])
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
