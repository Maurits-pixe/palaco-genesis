"""v11.2 independent challenge-bound custody evidence regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_lineage_v109 import SignedArchiveReceiptLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_publication_archive_receipt_segmented_v111 import prepare
from witness_publication_archive_receipt_custody_v112 import attest, verify

CHALLENGE = "a" * 64


class CustodySegmentChallengeTests(unittest.TestCase):
    def setUp(self):
        fx = SignedArchiveReceiptLineageTests(methodName="test_empty_history_genesis")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.pin = fx.save()["latest_digest"]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.bundle = Path(self.temp.name) / "segmented"
        self.exporter = Ed25519PrivateKey.generate()
        prepare(self.bundle, fx.path, self.pin, fx.roster, self.exporter)
        self.signers = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {public_id(k.public_key()): k.public_key() for k in self.signers}
        self.receipts = [self.sign(k) for k in self.signers]

    def sign(self, signer):
        return attest(self.bundle, CHALLENGE, self.pin, self.exporter.public_key(),
                      self.fx.roster, signer)

    def verify(self, receipts=None, challenge=CHALLENGE, keys=None):
        return verify(self.bundle, self.receipts if receipts is None else receipts,
                      challenge, self.pin, self.exporter.public_key(),
                      self.fx.roster, self.keys if keys is None else keys)

    def test_two_independent_custodians(self):
        result = self.verify()
        self.assertEqual(result["custodians"], 2)
        self.assertEqual(result["authorization"], "DENY")

    def test_duplicate_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[self.receipts[0], self.receipts[0]])

    def test_missing_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[self.receipts[0]])

    def test_unknown_custodian_denied(self):
        other = self.sign(Ed25519PrivateKey.generate())
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[self.receipts[0], other])

    def test_stale_challenge_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(challenge="b" * 64)

    def test_modified_signature_denied(self):
        doc = json.loads(self.receipts[0])
        doc["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[serialize(doc), self.receipts[1]])

    def test_modified_segment_denied(self):
        p = self.bundle / "segment-000001.json"
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_segment_denied(self):
        (self.bundle / "segment-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_root_denied(self):
        p = self.bundle / "manifest.json"
        p.write_bytes(p.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_added_unlisted_segment_denied(self):
        (self.bundle / "segment-000002.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_swapped_trust_roster_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        other = self.signers[0].public_key()
        keys = {public_id(other): other, public_id(outsider): outsider}
        with self.assertRaises(EvidenceRejected):
            self.verify(keys=keys)

    def test_forged_receipt_inventory_denied(self):
        doc = json.loads(self.receipts[0])
        doc["inventory"][0]["size"] += 1
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[serialize(doc), self.receipts[1]])

    def test_noncanonical_receipt_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipts=[self.receipts[0] + b" ", self.receipts[1]])


if __name__ == "__main__":
    unittest.main()
