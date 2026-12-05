"""v8.4 signed independent archive custody and competing receipt tests."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_complete_archive_v83 import CompleteArchiveTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_archive_custody_v84 import (
    inventory, sign, verify_quorum, initialize, record, inspect_record,
)

NONCE = "7" * 64


class ArchiveCustodyTests(unittest.TestCase):
    def setUp(self):
        self.fx = CompleteArchiveTests(methodName="test_full_original_bundle_verified")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.custodians = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.pinned = {public_id(key.public_key()): key.public_key()
                       for key in self.custodians}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.register = Path(temp.name) / "archive-custody.sqlite3"
        initialize(self.register)
        self.proof = self.prove()

    def args(self):
        return (self.fx.archive, self.fx.fx.pin,
                self.fx.archive_signer.public_key(), self.fx.exporters,
                self.fx.fx.fx.fx.fx.senders, self.fx.fx.fx.fx.fx.receivers,
                self.fx.fx.recipients)

    def prove(self):
        return inventory(*self.args())

    def receipts(self, signers=(0, 1), nonce=NONCE, proof=None):
        return [sign(nonce, self.proof if proof is None else proof,
                     self.custodians[index]) for index in signers]

    def store(self, receipts=None, nonce=NONCE):
        return record(self.register, *self.args(), nonce,
                      self.receipts(nonce=nonce) if receipts is None else receipts,
                      self.pinned)

    def check(self):
        return inspect_record(self.register, *self.args(), NONCE, self.pinned)

    def test_two_of_three_archive_custody(self):
        self.assertEqual(self.store()["authorization"], "DENY")
        self.assertEqual(self.check()["status"], "VERIFIED_REFERENCE_ARCHIVE_CUSTODY")

    def test_three_consistent_custodians(self):
        self.store(self.receipts((0, 1, 2)))
        self.assertEqual(self.check()["archive_count"], 1)

    def test_single_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(self.receipts((0,)))

    def test_duplicate_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(self.receipts((0, 0)))

    def test_conflicting_third_custodian_denied(self):
        wrong = dict(self.proof)
        wrong["inventory_sha256"] = "f" * 64
        receipts = self.receipts() + self.receipts((2,), proof=wrong)
        with self.assertRaises(EvidenceRejected):
            self.store(receipts)

    def test_untrusted_custodian_denied(self):
        unknown = Ed25519PrivateKey.generate()
        with self.assertRaises(EvidenceRejected):
            self.store([self.receipts((0,))[0], sign(NONCE, self.proof, unknown)])

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.store(self.receipts(nonce="8" * 64))

    def test_bad_signature_denied(self):
        receipt = json.loads(self.receipts((1,))[0])
        receipt["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.store([self.receipts((0,))[0], serialize(receipt)])

    def test_duplicate_receipt_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_alternate_nonce_same_archive_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store(self.receipts(nonce="8" * 64), nonce="8" * 64)

    def test_source_file_deleted_denied(self):
        (self.fx.archive / "receipt-000001" / "bundle" / "entry-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_source_manifest_tampered_denied(self):
        target = self.fx.archive / "archive-manifest.json"
        target.write_bytes(target.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_receipt_register_tampered_denied(self):
        self.store()
        with sqlite3.connect(self.register) as connection:
            connection.execute("UPDATE custody SET receipts=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_inventory_metadata_tampered_denied(self):
        self.store()
        with sqlite3.connect(self.register) as connection:
            connection.execute("UPDATE custody SET inventory_sha256=?", ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.check()

    def test_unknown_roster_denied(self):
        with self.assertRaises(EvidenceRejected):
            verify_quorum(NONCE, self.proof, self.receipts(),
                          {public_id(self.custodians[0].public_key()):
                           self.custodians[0].public_key()})

    def test_noncanonical_receipt_denied(self):
        receipts = self.receipts()
        with self.assertRaises(EvidenceRejected):
            self.store([receipts[0] + b" ", receipts[1]])

    def test_no_register_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.register)


if __name__ == "__main__":
    unittest.main()
