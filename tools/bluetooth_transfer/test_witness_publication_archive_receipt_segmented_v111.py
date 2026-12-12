"""v11.1 signed segmented receipt-export negative regressions."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_lineage_v109 import SignedArchiveReceiptLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO
from witness_publication_archive_receipt_segmented_v111 import prepare, inspect, SEGMENT_SIZE
from witness_publication_archive_receipt_lineage_v109 import initialize


class SegmentedSignedReceiptExportTests(unittest.TestCase):
    def setUp(self):
        self.fx = SignedArchiveReceiptLineageTests(methodName="test_empty_history_genesis")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.pin = self.fx.save()["latest_digest"]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "signed-segmented-export"
        self.signer = Ed25519PrivateKey.generate()
        self.export()

    def export(self):
        prepare(self.bundle, self.fx.path, self.pin, self.fx.roster, self.signer)

    def verify(self, head=None, signer=None):
        return inspect(self.bundle, self.pin if head is None else head,
                       self.signer.public_key() if signer is None else signer,
                       self.fx.roster)

    def manifest(self):
        return json.loads((self.bundle / "manifest.json").read_bytes())

    def resign(self, doc):
        body = {k: v for k, v in doc.items() if k != "signature"}
        doc["signature"] = base64.b64encode(self.signer.sign(serialize(body))).decode("ascii")
        (self.bundle / "manifest.json").write_bytes(serialize(doc))

    def test_signed_single_segment(self):
        result = self.verify()
        self.assertEqual((result["count"], result["segments"]), (1, 1))
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(SEGMENT_SIZE, 32)

    def test_empty_genesis(self):
        empty = self.root / "empty.sqlite"
        initialize(empty)
        target = self.root / "empty-export"
        prepare(target, empty, ZERO, self.fx.roster, self.signer)
        self.assertEqual(inspect(target, ZERO, self.signer.public_key(),
                                 self.fx.roster)["segments"], 0)

    def test_two_events_contiguous(self):
        source, archive, nonce, head = self.fx.second()
        self.fx.pin = self.pin
        self.pin = self.fx.save(source, archive, nonce, head)["latest_digest"]
        self.bundle = self.root / "two-events"
        self.export()
        self.assertEqual(self.verify()["count"], 2)

    def test_two_linked_segments_and_missing_prior_segment(self):
        from unittest.mock import patch
        import witness_publication_archive_receipt_segmented_v111 as module
        source, archive, nonce, head = self.fx.second()
        self.fx.pin = self.pin
        self.pin = self.fx.save(source, archive, nonce, head)["latest_digest"]
        self.bundle = self.root / "linked-segments"
        with patch.object(module, "SEGMENT_SIZE", 1):
            self.export()
            self.assertEqual(self.verify()["segments"], 2)
            (self.bundle / "segment-000001.json").unlink()
            with self.assertRaises(EvidenceRejected):
                self.verify()

    def test_two_linked_segments_reordering_denied(self):
        from unittest.mock import patch
        import witness_publication_archive_receipt_segmented_v111 as module
        source, archive, nonce, head = self.fx.second()
        self.fx.pin = self.pin
        self.pin = self.fx.save(source, archive, nonce, head)["latest_digest"]
        self.bundle = self.root / "reordered-segments"
        with patch.object(module, "SEGMENT_SIZE", 1):
            self.export()
            a = self.bundle / "segment-000001.json"
            b = self.bundle / "segment-000002.json"
            first, second = a.read_bytes(), b.read_bytes()
            a.write_bytes(second)
            b.write_bytes(first)
            with self.assertRaises(EvidenceRejected):
                self.verify()

    def test_existing_directory_refused(self):
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_wrong_external_pin_refused(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_untrusted_export_signer_refused(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(signer=Ed25519PrivateKey.generate().public_key())

    def test_missing_segment_refused(self):
        (self.bundle / "segment-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_extra_segment_refused(self):
        (self.bundle / "segment-000002.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_segment_refused(self):
        segment = self.bundle / "segment-000001.json"
        segment.write_bytes(segment.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_modified_signed_root_refused(self):
        doc = self.manifest()
        doc["count"] = 0
        (self.bundle / "manifest.json").write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_resigned_truncation_still_refused(self):
        doc = self.manifest()
        doc["segments"] = []
        doc["count"] = 0
        self.resign(doc)
        (self.bundle / "segment-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_changed_original_receipt_refused_even_when_resigned(self):
        file = self.bundle / "segment-000001.json"
        segment = json.loads(file.read_bytes())
        event = json.loads(base64.b64decode(segment["events"][0]["payload_b64"]))
        receipt = json.loads(base64.b64decode(event["receipt_b64"]))
        receipt["signature"] = "AA=="
        event["receipt_b64"] = base64.b64encode(serialize(receipt)).decode("ascii")
        raw_event = serialize(event)
        segment["events"][0]["payload_b64"] = base64.b64encode(raw_event).decode("ascii")
        from witness_handoff_lineage_v79 import digest
        segment["events"][0]["sha256"] = digest(raw_event)
        raw_segment = serialize(segment)
        file.write_bytes(raw_segment)
        doc = self.manifest()
        doc["segments"][0]["sha256"] = digest(raw_segment)
        self.resign(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_corrupted_segment_descriptor_refused(self):
        doc = self.manifest()
        doc["segments"][0]["first"] = 2
        self.resign(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify()


if __name__ == "__main__":
    unittest.main()
