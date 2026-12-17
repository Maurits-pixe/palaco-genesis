"""v13.0 independently pinned transferable archive ZIP regressions."""
from io import BytesIO
import zipfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_conflict_archive_manifest_v129 import (
    DualCustodianArchiveManifestTests,
)
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected
from witness_publication_archive_receipt_transfer_bundle_v130 import (
    create_bundle, verify_bundle,
)

NONCE = "c" * 64


class TransferableArchiveBundleTests(unittest.TestCase):
    def setUp(self):
        fx = DualCustodianArchiveManifestTests(
            methodName="test_complete_two_custodian_archive")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.signers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.keys = {public_id(k.public_key()): k.public_key() for k in self.signers}
        self.raw = self.sign()

    def sign(self, **changes):
        kwargs = dict(
            v129_manifest=self.fx.raw,
            core_files=self.fx.files,
            historical_sources=self.fx.fx.sources,
            nonce=NONCE,
            custodians=self.signers,
        )
        kwargs.update(changes)
        return create_bundle(**kwargs)

    def verify(self, raw=None, **changes):
        evidence = self.raw if raw is None else raw
        kwargs = dict(
            independently_pinned_bundle_digest=digest(evidence),
            independently_pinned_manifest_digest=digest(self.fx.raw),
            independently_trusted_transport_custodians=self.keys,
            independently_trusted_v129_custodians=self.fx.keys,
            independently_pinned_succession_head=self.fx.fx.head,
            independently_pinned_succession_count=1,
            independently_sourced_history=self.fx.fx.sources,
            nonce=NONCE,
            v129_nonce="a" * 64,
        )
        kwargs.update(changes)
        return verify_bundle(evidence, **kwargs)

    def repack(self, changes):
        archive = {}
        with zipfile.ZipFile(BytesIO(self.raw)) as source:
            for name in source.namelist():
                archive[name] = source.read(name)
        archive.update(changes)
        output = BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
            for name, data in archive.items():
                target.writestr(name, data)
        return output.getvalue()

    def test_valid_dual_signed_bundle(self):
        result = self.verify()
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(result["count"], 1)
        self.assertGreaterEqual(result["members"], 5)

    def test_deterministic_zip_bytes(self):
        self.assertEqual(self.sign(), self.raw)

    def test_missing_transport_custodian(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.signers[0], self.signers[0]))

    def test_wrong_trusted_transport_custodian(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.keys)
        changed.pop(next(iter(changed)))
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_transport_custodians=changed)

    def test_wrong_v129_custodian(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.fx.keys)
        changed.pop(next(iter(changed)))
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_v129_custodians=changed)

    def test_old_succession_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_succession_head=ZERO)

    def test_wrong_succession_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_succession_count=0)

    def test_wrong_original_manifest_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_manifest_digest=ZERO)

    def test_wrong_bundle_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_bundle_digest=ZERO)

    def test_nonce_replay_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="f" * 64)

    def test_wrong_original_manifest_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(v129_nonce="f" * 64)

    def test_missing_historical_source_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_sourced_history=[])

    def test_changed_original_conflict_claim_denied(self):
        name = "history/000001/000001-claim-a.json"
        tampered = self.repack({name: b"forged"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_changed_source_checkpoint_denied(self):
        tampered = self.repack({"checkpoint-000001.json": b"forged"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_changed_sqlite_denied(self):
        tampered = self.repack({"succession.sqlite": b"forged"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_changed_transport_inventory_denied(self):
        tampered = self.repack({"bundle-v130.json": b"{}"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_extra_unauthorized_file_denied(self):
        tampered = self.repack({"injected.txt": b"evil"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_path_traversal_member_denied(self):
        tampered = self.repack({"../escape": b"evil"})
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=tampered)

    def test_duplicate_zip_member_denied(self):
        output = BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("manifest-v129.json", self.fx.raw)
            archive.writestr("manifest-v129.json", self.fx.raw)
            archive.writestr("bundle-v130.json", b"{}")
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=output.getvalue())

    def test_invalid_archive_bytes_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=b"not a zip")


if __name__ == "__main__":
    unittest.main()
