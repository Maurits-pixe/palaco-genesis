"""v13.1 signed portable historical SQLite snapshot security regressions."""
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_transfer_bundle_v130 import (
    TransferableArchiveBundleTests,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_historic_snapshots_v131 import (
    _paths, _snapshot_members, _replace_paths,
    create_bundle, verify_bundle,
)

NONCE = "d" * 64


class PortableHistoricalSnapshotTests(unittest.TestCase):
    def setUp(self):
        fx = TransferableArchiveBundleTests(
            methodName="test_valid_dual_signed_bundle")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.sources = fx.fx.fx.sources
        self.snapshots = _snapshot_members(self.sources)
        self.snapshot_pins = {name: digest(raw)
                              for name, raw in self.snapshots.items()}
        self.signers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.keys = {public_id(k.public_key()): k.public_key()
                     for k in self.signers}
        self.inner_args = {
            "independently_pinned_manifest_digest": digest(fx.fx.raw),
            "independently_trusted_transport_custodians": fx.keys,
            "independently_trusted_v129_custodians": fx.fx.keys,
            "independently_pinned_succession_head": fx.fx.fx.head,
            "independently_pinned_succession_count": 1,
            "nonce": "c" * 64,
            "v129_nonce": "a" * 64,
        }
        self.raw = self.sign()

    def sign(self, **changes):
        kwargs = dict(
            original_v130=self.fx.raw,
            original_sources=self.sources,
            nonce=NONCE, custodians=self.signers)
        kwargs.update(changes)
        return create_bundle(**kwargs)

    def verify(self, raw=None, **changes):
        package = self.raw if raw is None else raw
        kwargs = dict(
            independently_pinned_v131_digest=digest(package),
            independently_pinned_v130_digest=digest(self.fx.raw),
            independently_pinned_snapshot_digests=self.snapshot_pins,
            original_source_descriptors=self.sources,
            nonce=NONCE,
            independently_trusted_v131_custodians=self.keys,
            v130_verification_args=self.inner_args,
        )
        kwargs.update(changes)
        return verify_bundle(package, **kwargs)

    def repack(self, changes=None, remove=()):
        with zipfile.ZipFile(BytesIO(self.raw), "r") as source:
            files = {name: source.read(name) for name in source.namelist()}
        for name in remove:
            files.pop(name)
        files.update(changes or {})
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(files):
                target.writestr(name, files[name])
        return buffer.getvalue()

    def test_valid_history_reconstruction(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_PORTABLE_HISTORIC_SNAPSHOTS")
        self.assertGreater(result["snapshots"], 0)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_deterministic_signed_zip(self):
        self.assertEqual(self.raw, self.sign())

    def test_original_sender_paths_not_needed_for_recipient(self):
        missing = {str(path): Path("/offline/absent") / f"{index:06d}.sqlite"
                   for index, path in enumerate(_paths(self.sources), 1)}
        descriptors = _replace_paths(self.sources, missing)
        self.assertEqual(self.verify(original_source_descriptors=descriptors)["count"], 1)

    def test_missing_one_history_snapshot_denied(self):
        first = sorted(self.snapshots)[0]
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack(remove=[first]))

    def test_modified_one_history_snapshot_denied(self):
        first = sorted(self.snapshots)[0]
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({first: b"bad"}))

    def test_added_unapproved_snapshot_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"snapshots/999999.sqlite": b"SQLite format 3\x00"}))

    def test_untrusted_outer_signer_denied(self):
        stranger = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.keys)
        changed.pop(next(iter(changed)))
        changed[public_id(stranger)] = stranger
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_v131_custodians=changed)

    def test_same_outer_custodian_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.signers[0], self.signers[0]))

    def test_stale_independent_outer_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v131_digest=ZERO)

    def test_stale_independent_inner_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v130_digest=ZERO)

    def test_wrong_one_snapshot_pin_denied(self):
        pins = dict(self.snapshot_pins)
        pins[next(iter(pins))] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_snapshot_digests=pins)

    def test_missing_independent_snapshot_pin_denied(self):
        pins = dict(self.snapshot_pins)
        pins.pop(next(iter(pins)))
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_snapshot_digests=pins)

    def test_wrong_historical_trust_root_denied(self):
        wrong = dict(self.inner_args)
        wrong["independently_pinned_succession_head"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(v130_verification_args=wrong)

    def test_wrong_transport_original_custodian_denied(self):
        wrong = dict(self.inner_args)
        wrong["independently_trusted_transport_custodians"] = self.keys
        with self.assertRaises(EvidenceRejected):
            self.verify(v130_verification_args=wrong)

    def test_replay_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="e" * 64)

    def test_injected_inner_pin_override_denied(self):
        wrong = dict(self.inner_args)
        wrong["independently_pinned_bundle_digest"] = digest(self.fx.raw)
        with self.assertRaises(EvidenceRejected):
            self.verify(v130_verification_args=wrong)

    def test_injected_history_override_denied(self):
        wrong = dict(self.inner_args)
        wrong["independently_sourced_history"] = self.sources
        with self.assertRaises(EvidenceRejected):
            self.verify(v130_verification_args=wrong)

    def test_missing_original_inner_bundle_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack(remove=["bundle-v130.zip"]))

    def test_extra_path_traversal_member_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"../escape.sqlite": b"x"}))

    def test_corrupted_outer_transport_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=b"not a zip")


if __name__ == "__main__":
    unittest.main()
