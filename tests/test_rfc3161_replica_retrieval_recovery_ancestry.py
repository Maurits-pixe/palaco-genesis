"""v5.5 stored-file retrieval and candidate ancestry regressions."""
import copy
import importlib.util
import os
import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("replica_retrieval_v55",
           "tools/rfc3161_replica_retrieval_recovery_ancestry.py")
fixture = load("replica_retrieval_fixture_v54",
               "tests/test_rfc3161_incident_replica_recovery_continuity.py")


class ReplicaRetrievalAncestryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IndependentIncidentReplicationTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.addCleanup(self.f.f.doCleanups)
        with sqlite3.connect(self.f.f.db) as conn:
            rows = conn.execute("""SELECT sequence, previous_entry_sha256,
                incident_report_sha256, raw_incident_report, entry_sha256
                FROM incident_evidence ORDER BY sequence""").fetchall()
        import json
        self.raw = mod.replica.registry._canonical([
            {"sequence": seq, "previous_entry_sha256": prev,
             "incident_report_sha256": report,
             "incident_report": json.loads(raw.decode("utf-8")),
             "entry_sha256": sha}
            for seq, prev, report, raw, sha in rows])
        self.paths = {}
        for rid in self.f.receipts:
            p = Path(self.f.f.temp.name) / (rid + ".json")
            p.write_bytes(self.raw)
            self.paths[rid] = str(p)

    def retrieve(self, paths=None, inputs=None):
        return mod.verify_stored_incident_replicas(
            self.f.replica_args if inputs is None else inputs,
            self.paths if paths is None else paths)

    def chain_args(self):
        return dict(database_path=self.f.f.db,
                    expected_ledger_head_sha256=self.f.head,
                    expected_ledger_entry_count=1,
                    recovery_entries=self.f.chain,
                    expected_initial_recovery_sha256=self.f.initial,
                    expected_terminal_recovery_sha256=self.f.terminal,
                    recovery_keys=self.f.chain_keys,
                    recovery_organizations=self.f.chain_orgs,
                    revoked_recovery_signers=set())

    def test_actual_two_file_reads_stay_hold(self):
        out = self.retrieve()
        self.assertTrue(out["stored_replica_content_valid"], out["reason"])
        self.assertEqual(out["retrieved_replica_count"], 2)
        self.assertFalse(out["remote_storage_proven"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_modified_bytes_rejected(self):
        Path(self.paths["replica-b"]).write_bytes(self.raw + b" ")
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])

    def test_missing_file_or_identity_rejected(self):
        Path(self.paths["replica-b"]).unlink()
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])
        self.assertFalse(self.retrieve({"replica-a": self.paths["replica-a"]})[
            "stored_replica_content_valid"])

    def test_hardlink_alias_rejected(self):
        p = Path(self.paths["replica-b"])
        p.unlink()
        os.link(self.paths["replica-a"], p)
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])

    def test_symlink_rejected(self):
        p = Path(self.paths["replica-b"])
        p.unlink()
        p.symlink_to(self.paths["replica-a"])
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])

    def test_empty_oversize_or_nonregular_file_rejected(self):
        p = Path(self.paths["replica-b"])
        p.write_bytes(b"")
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])
        with p.open("wb") as stream:
            stream.truncate(mod.MAX_SNAPSHOT_BYTES + 1)
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])
        p.unlink()
        p.mkdir()
        self.assertFalse(self.retrieve()["stored_replica_content_valid"])

    def test_receipt_nonce_mismatch_rejected(self):
        args = dict(self.f.replica_args, challenge_nonce_sha256="f" * 64)
        self.assertFalse(self.retrieve(inputs=args)["stored_replica_content_valid"])

    def test_full_signed_ancestry_idempotent_not_progress(self):
        out = mod.verify_recovery_candidate_ancestry(self.chain_args())
        self.assertTrue(out["recovery_candidate_ancestry_valid"], out["reason"])
        self.assertEqual(out["strict_extension_count"], 0)
        self.assertFalse(out["authorization_granted"])

    def test_forged_chain_rejected_before_ancestry(self):
        args = self.chain_args()
        args["recovery_entries"] = copy.deepcopy(args["recovery_entries"])
        args["recovery_entries"][0]["signature_set"][0]["signature_hex"] = "0" * 128
        self.assertFalse(mod.verify_recovery_candidate_ancestry(args)[
            "recovery_candidate_ancestry_valid"])

    def test_verified_prefix_comparison(self):
        inputs = self.f.f.left["checkpoint_inputs"]["history_inputs"]
        left = mod.history.verify_historical_egress_publication_and_witness_chain(**inputs)
        right = mod.history.verify_historical_egress_publication_and_witness_chain(
            **self.f.f.right["checkpoint_inputs"]["history_inputs"])
        self.assertTrue(left["egress_publication_history_valid"])
        self.assertTrue(right["egress_publication_history_valid"])
        self.assertFalse(mod._extends(left, right))
        self.assertTrue(mod._extends(left, left))
        # Unit-level prefix predicate: synthetic extra item, not signed extension.
        extended = copy.deepcopy(left)
        extended["verified_publications"].append({"publication_sha256": "f" * 64})
        self.assertTrue(mod._extends(left, extended))
        self.assertFalse(mod._extends(extended, left))
        extended["genesis_policy_sha256"] = "f" * 64
        self.assertFalse(mod._extends(left, extended))


if __name__ == "__main__":
    unittest.main()
