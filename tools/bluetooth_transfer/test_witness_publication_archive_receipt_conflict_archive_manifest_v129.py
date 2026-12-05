"""v12.9 full signed conflict archive manifest regressions."""
import json
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_conflict_archive_succession_v128 import (
    ConflictArchiveSuccessionTests,
)
from witness_publication_archive_receipt_conflict_archive_manifest_v129 import (
    create_manifest, verify_manifest, compare_verified_copies,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "a" * 64


class DualCustodianArchiveManifestTests(unittest.TestCase):
    def setUp(self):
        fx = ConflictArchiveSuccessionTests(methodName="test_signed_checkpoint_succession")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        fx.append_one()
        self.signers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.keys = {public_id(k.public_key()): k.public_key() for k in self.signers}
        self.files = {
            "succession.sqlite": fx.path.read_bytes(),
            "checkpoint-000001.json": fx.source["checkpoint"],
        }
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "journal": self.fx.path,
            "independently_pinned_head": self.fx.head,
            "independently_pinned_count": 1,
            "independent_sources": self.fx.sources,
            "files": self.files,
            "nonce": NONCE,
            "custodians": self.signers,
        }
        args.update(changes)
        return create_manifest(**args)

    def verify(self, raw=None, **changes):
        evidence = self.raw if raw is None else raw
        args = {
            "journal": self.fx.path,
            "independently_pinned_head": self.fx.head,
            "independently_pinned_count": 1,
            "independent_sources": self.fx.sources,
            "files": self.files,
            "nonce": NONCE,
            "independently_trusted_custodians": self.keys,
            "independently_pinned_manifest_digest": digest(evidence),
        }
        args.update(changes)
        return verify_manifest(evidence, **args)

    def test_complete_two_custodian_archive(self):
        result = self.verify()
        self.assertEqual((result["file_count"], result["count"]), (2, 1))
        self.assertEqual(result["authorization"], "DENY")

    def test_duplicate_manifest_signer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.signers[0], self.signers[0]))

    def test_missing_checkpoint_file_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(files={"succession.sqlite": self.files["succession.sqlite"]})

    def test_missing_sqlite_journal_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(files={"checkpoint-000001.json": self.files["checkpoint-000001.json"]})

    def test_additional_unapproved_file_denied(self):
        changed = {**self.files, "unexpected.txt": b"data"}
        with self.assertRaises(EvidenceRejected):
            self.verify(files=changed)

    def test_modified_checkpoint_file_denied(self):
        changed = {**self.files, "checkpoint-000001.json": b"corrupted"}
        with self.assertRaises(EvidenceRejected):
            self.verify(files=changed)

    def test_modified_sqlite_file_denied(self):
        changed = {**self.files, "succession.sqlite": b"corrupted"}
        with self.assertRaises(EvidenceRejected):
            self.verify(files=changed)

    def test_wrong_expected_source_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_head=ZERO)

    def test_wrong_expected_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_count=0)

    def test_missing_historical_source_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_sources=[])

    def test_untrusted_custodian_denied(self):
        changed = dict(self.keys)
        changed.pop(next(iter(changed)))
        stranger = Ed25519PrivateKey.generate().public_key()
        changed[public_id(stranger)] = stranger
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_custodians=changed)

    def test_missing_custodian_signature_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"].pop(next(iter(changed["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_invalid_signature_even_with_matching_digest_denied(self):
        changed = json.loads(self.raw)
        changed["signatures"][next(iter(changed["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(changed))

    def test_wrong_external_manifest_digest_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_manifest_digest=ZERO)

    def test_changed_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="f" * 64)

    def test_deleted_history_after_manifest_denied(self):
        with sqlite3.connect(self.fx.path) as con:
            con.execute("DELETE FROM conflict_archive_succession")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_mutated_history_after_manifest_denied(self):
        with sqlite3.connect(self.fx.path) as con:
            con.execute("UPDATE conflict_archive_succession SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_matching_verifiable_copies(self):
        checked = self.verify()
        result = compare_verified_copies(checked, checked)
        self.assertEqual(result["classification"], "MATCHING_PINNED_MANIFESTS")

    def test_conflicting_pinned_copy_detection(self):
        checked = self.verify()
        other = {**checked, "manifest_digest": "f" * 64}
        result = compare_verified_copies(checked, other)
        self.assertEqual(result["classification"], "DIVERGENT_PINNED_ARCHIVE_COPIES")
        self.assertEqual(result["authorization"], "DENY")

    def test_noncanonical_manifest_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
