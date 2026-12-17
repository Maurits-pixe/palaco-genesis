"""v8.9 signed dossier-history export and independent receiver audit tests."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_lineage_v88 import DossierLineageTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_export_v89 import prepare, inspect, _unsigned


class DossierExportTests(unittest.TestCase):
    def setUp(self):
        self.fx = DossierLineageTests(methodName="test_empty_history")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.pin = self.fx.save()["latest_digest"]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "dossier-export"
        self.exporter = Ed25519PrivateKey.generate()
        self.export()

    def export(self):
        prepare(self.bundle, self.fx.path, self.fx.pin, 0, ZERO, ZERO,
                self.fx.senders, self.fx.receivers,
                self.fx.fx.fx.roster, self.exporter)

    def receive(self, latest=None, exporter=None, senders=None,
                receivers=None, base=ZERO):
        return inspect(
            self.bundle, self.fx.pin if latest is None else latest,
            0, ZERO, base,
            self.exporter.public_key() if exporter is None else exporter,
            self.fx.senders if senders is None else senders,
            self.fx.receivers if receivers is None else receivers,
            self.fx.fx.fx.roster)

    def test_valid_signed_complete_history(self):
        self.assertEqual(self.receive()["count"], 1)
        self.assertEqual(self.receive()["authorization"], "DENY")

    def test_empty_genesis_export(self):
        from witness_publication_lineage_v88 import initialize
        fresh = self.root / "fresh.sqlite3"
        initialize(fresh)
        empty = self.root / "empty-export"
        prepare(empty, fresh, ZERO, 0, ZERO, ZERO,
                self.fx.senders, self.fx.receivers,
                self.fx.fx.fx.roster, self.exporter)
        self.assertEqual(inspect(
            empty, ZERO, 0, ZERO, ZERO, self.exporter.public_key(),
            self.fx.senders, self.fx.receivers,
            self.fx.fx.fx.roster)["count"], 0)

    def test_two_successive_dossiers(self):
        source, nonce, head = self.fx.second()
        self.fx.pin = self.fx.save(source, nonce, 1, ZERO, head)["latest_digest"]
        self.bundle = self.root / "two-dossiers"
        self.export()
        self.assertEqual(self.receive()["count"], 2)

    def test_old_external_history_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(latest=ZERO)

    def test_wrong_independent_exporter_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(exporter=Ed25519PrivateKey.generate().public_key())

    def test_wrong_base_checkpoint_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.receive(base="f" * 64)

    def test_untrusted_sender_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.receive(senders={public_id(outsider): outsider})

    def test_untrusted_receiver_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.receive(receivers={public_id(outsider): outsider})

    def test_removed_manifest_denied(self):
        (self.bundle / "manifest.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_removed_event_denied(self):
        (self.bundle / "dossier-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_extra_file_denied(self):
        (self.bundle / "unauthorized.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_modified_event_denied(self):
        path = self.bundle / "dossier-000001.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_modified_manifest_signature_denied(self):
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["signature"] = "AA=="
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_noncanonical_manifest_denied(self):
        path = self.bundle / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_missing_event_hidden_by_resigned_manifest_denied(self):
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["count"] = 0
        doc["files"] = []
        body = {k: v for k, v in doc.items() if k != "signature"}
        doc["signature"] = base64.b64encode(
            self.exporter.sign(serialize(body))).decode("ascii")
        path.write_bytes(serialize(doc))
        (self.bundle / "dossier-000001.json").unlink()
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_recomputed_file_hash_does_not_override_historical_signature(self):
        event_path = self.bundle / "dossier-000001.json"
        event = json.loads(event_path.read_bytes())
        packet = json.loads(base64.b64decode(event["packet"]))
        packet["signature"] = "AA=="
        event["packet"] = base64.b64encode(serialize(packet)).decode("ascii")
        altered = serialize(event)
        event_path.write_bytes(altered)
        # Attacker can re-sign the outer manifest; the historical sender
        # signature must still be verified independently and rejected.
        path = self.bundle / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["files"][0]["sha256"] = digest(altered)
        doc["latest_history_digest"] = digest(altered)
        body = {k: v for k, v in doc.items() if k != "signature"}
        doc["signature"] = base64.b64encode(
            self.exporter.sign(serialize(body))).decode("ascii")
        path.write_bytes(serialize(doc))
        with self.assertRaises(EvidenceRejected):
            self.receive(latest=digest(altered))

    def test_symlink_original_event_denied(self):
        path = self.bundle / "dossier-000001.json"
        separate = self.root / "original.json"
        separate.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(separate)
        with self.assertRaises(EvidenceRejected):
            self.receive()

    def test_no_export_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            self.export()

    def test_source_rollback_before_export_denied(self):
        self.bundle = self.root / "rolled-back-export"
        self.fx.pin = "f" * 64
        with self.assertRaises(EvidenceRejected):
            self.export()


if __name__ == "__main__":
    unittest.main()
