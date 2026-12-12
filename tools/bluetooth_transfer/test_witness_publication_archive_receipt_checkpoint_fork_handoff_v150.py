"""v15.0 portable forensic fork incident history and dual signed receipts."""
from io import BytesIO
import json
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149 import (
    VerifiedForkIncidentArchiveTests,
)
from witness_publication_archive_receipt_checkpoint_fork_handoff_v150 import (
    create_handoff, verify_handoff,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class PortableForkIncidentHandoffTests(unittest.TestCase):
    def setUp(self):
        fixture = VerifiedForkIncidentArchiveTests(
            methodName="test_atomic_registration_and_full_historical_replay")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        fixture.store()
        self.recipients = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key()
                       for k in self.recipients}
        self.bundle = self.export()

    def export(self, **changes):
        args = {
            "path": self.fx.path,
            "independently_pinned_head": digest(self.fx.raw),
            "independently_pinned_count": 1,
            "original_incidents": [self.fx.original],
            "trusted_archivists": self.fx.roster,
            "nonce": NONCE,
            "recipient_keys": self.recipients,
        }
        args.update(changes)
        return create_handoff(**args)

    def verify(self, bundle=None, **changes):
        raw = self.bundle if bundle is None else bundle
        args = {
            "raw": raw, "independently_pinned_bundle_digest": digest(raw),
            "independently_pinned_head": digest(self.fx.raw),
            "independently_pinned_count": 1,
            "independently_pinned_database_digest": digest(self.fx.path.read_bytes()),
            "original_incidents": [self.fx.original],
            "trusted_archivists": self.fx.roster,
            "trusted_recipients": self.roster,
            "nonce": NONCE,
        }
        args.update(changes)
        return verify_handoff(**args)

    @staticmethod
    def repack(raw, changes=None, remove=()):
        with zipfile.ZipFile(BytesIO(raw), "r") as source:
            original = {name: source.read(name) for name in source.namelist()
                        if name not in remove}
        original.update(changes or {})
        sink = BytesIO()
        with zipfile.ZipFile(sink, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(original):
                target.writestr(name, original[name])
        return sink.getvalue()

    def test_exact_pinned_signed_handoff_roundtrip(self):
        checked = self.verify()
        self.assertEqual(checked["entries"], 1)
        self.assertEqual(checked["latest_digest"], digest(self.fx.raw))
        self.assertEqual(checked["authorization"], "DENY")
        self.assertEqual(checked["status"],
                         "VERIFIED_PINNED_PORTABLE_FORK_INCIDENT_HANDOFF")

    def test_deterministic_export(self):
        self.assertEqual(self.bundle, self.export())

    def test_original_incident_archive_not_mutated(self):
        before = self.fx.path.read_bytes()
        self.verify()
        self.assertEqual(self.fx.path.read_bytes(), before)

    def test_two_independent_recipient_ids(self):
        self.assertEqual(self.verify()["recipients"], sorted(self.roster))

    def test_wrong_external_bundle_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_bundle_digest=ZERO)

    def test_wrong_external_database_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_database_digest=ZERO)

    def test_wrong_external_history_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_head=ZERO)

    def test_wrong_external_history_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_count=0)

    def test_missing_original_fork_incident_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(original_incidents=[])

    def test_tampered_original_incident_pin_denied(self):
        altered = dict(self.fx.original)
        altered["independent_incident_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(original_incidents=[altered])

    def test_duplicate_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.export(recipient_keys=(self.recipients[0], self.recipients[0]))

    def test_untrusted_recipient_denied(self):
        other = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        changed[public_id(other)] = other
        with self.assertRaises(EvidenceRejected):
            self.verify(trusted_recipients=changed)

    def test_missing_one_receipt_denied(self):
        altered = self.repack(self.bundle, remove=("receipts/02.json",))
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_forged_one_recipient_signature_denied(self):
        with zipfile.ZipFile(BytesIO(self.bundle), "r") as archive:
            receipt = json.loads(archive.read("receipts/01.json"))
        receipt["signature"] = "AA=="
        altered = self.repack(self.bundle, {"receipts/01.json": serialize(receipt)})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_changed_sqlite_evidence_denied(self):
        altered = self.repack(self.bundle, {"fork-incidents.sqlite": b"not-sqlite"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_noncanonical_manifest_denied(self):
        with zipfile.ZipFile(BytesIO(self.bundle), "r") as archive:
            manifest = archive.read("manifest.json")
        altered = self.repack(self.bundle, {"manifest.json": manifest + b" "})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_extra_member_denied(self):
        altered = self.repack(self.bundle, {"untrusted": b"extra"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_failed_original_history_replay_denied(self):
        altered = dict(self.fx.original)
        altered["second"] = {}
        with self.assertRaises(EvidenceRejected):
            self.verify(original_incidents=[altered])


if __name__ == "__main__":
    unittest.main()
