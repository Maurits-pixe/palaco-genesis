"""v16.2 dual-recipient portable attestation registry history assurances."""
from io import BytesIO
import json
import unittest
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_proof_ledger_attestation_registry_v161 import (
    DurableSignedProofLedgerAttestationRegistryTests,
)
from witness_publication_archive_receipt_attestation_history_handoff_v162 import (
    create_handoff, verify_handoff,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "c" * 64


class PortableSignedAttestationHistoryTests(unittest.TestCase):
    def setUp(self):
        fixture = DurableSignedProofLedgerAttestationRegistryTests(
            methodName="test_atomic_first_record_and_full_independent_replay")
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
            "independently_pinned_head": digest(self.fx.event),
            "independently_pinned_count": 1,
            "original_attestations": [self.fx.original],
            "trusted_archivists": self.fx.roster,
            "nonce": NONCE,
            "recipient_keys": self.recipients,
        }
        args.update(changes)
        return create_handoff(**args)

    def verify(self, bundle=None, **changes):
        signed = self.bundle if bundle is None else bundle
        args = {
            "raw": signed, "independent_bundle_digest": digest(signed),
            "independent_database_digest": digest(self.fx.path.read_bytes()),
            "independent_head": digest(self.fx.event),
            "independent_count": 1,
            "original_attestations": [self.fx.original],
            "trusted_archivists": self.fx.roster,
            "trusted_recipients": self.roster,
            "nonce": NONCE,
        }
        args.update(changes)
        return verify_handoff(**args)

    @staticmethod
    def repack(raw, changes=None, remove=()):
        with zipfile.ZipFile(BytesIO(raw), "r") as source:
            files = {name: source.read(name) for name in source.namelist()
                     if name not in remove}
        files.update(changes or {})
        output = BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(files):
                target.writestr(name, files[name])
        return output.getvalue()

    def test_exact_pinned_dual_recipient_roundtrip(self):
        verified = self.verify()
        self.assertEqual(
            verified["status"], "VERIFIED_PINNED_PORTABLE_ATTESTATION_HISTORY_HANDOFF")
        self.assertEqual(verified["entries"], 1)
        self.assertEqual(verified["latest_digest"], digest(self.fx.event))
        self.assertEqual(verified["authorization"], "DENY")

    def test_deterministic_signed_export(self):
        self.assertEqual(self.bundle, self.export())

    def test_two_independent_recipient_identifiers(self):
        self.assertEqual(self.verify()["recipients"], sorted(self.roster))

    def test_wrong_external_bundle_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_bundle_digest=ZERO)

    def test_wrong_external_database_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_database_digest=ZERO)

    def test_wrong_external_history_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_head=ZERO)

    def test_wrong_external_history_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_count=0)

    def test_missing_original_comparison_proof_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(original_attestations=[])

    def test_tampered_original_comparison_proof_pin_denied(self):
        altered = dict(self.fx.original)
        altered["independent_proof_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(original_attestations=[altered])

    def test_duplicate_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.export(recipient_keys=(self.recipients[0], self.recipients[0]))

    def test_untrusted_recipient_denied(self):
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        outsider = Ed25519PrivateKey.generate().public_key()
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(trusted_recipients=changed)

    def test_missing_signed_receipt_denied(self):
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

    def test_changed_sqlite_database_denied(self):
        altered = self.repack(
            self.bundle, {"attestation-register.sqlite": b"not-sqlite"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_missing_database_member_denied(self):
        altered = self.repack(
            self.bundle, remove=("attestation-register.sqlite",))
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_unexpected_archive_member_denied(self):
        altered = self.repack(self.bundle, {"untrusted": b"extra"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_noncanonical_manifest_denied(self):
        with zipfile.ZipFile(BytesIO(self.bundle), "r") as archive:
            manifest = archive.read("manifest.json")
        altered = self.repack(
            self.bundle, {"manifest.json": manifest + b" "})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=altered)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_original_active_register_is_not_modified(self):
        before = self.fx.path.read_bytes()
        self.verify()
        self.assertEqual(self.fx.path.read_bytes(), before)

    def test_export_refuses_unsettled_sqlite_journal(self):
        sidecar = Path(str(self.fx.path) + "-journal")
        sidecar.write_bytes(b"unfinished transaction")
        with self.assertRaises(EvidenceRejected):
            self.export()
        self.assertTrue(sidecar.exists())


if __name__ == "__main__":
    unittest.main()
