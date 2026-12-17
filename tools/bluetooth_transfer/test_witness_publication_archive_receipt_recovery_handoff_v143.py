"""v14.3 portable recovery history with two signed recipient receipts."""
from io import BytesIO
import json
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_recovery_history_v142 import (
    DurableSignedRecoveryHistoryTests,
)
from witness_publication_archive_receipt_recovery_handoff_v143 import (
    create_handoff, verify_handoff,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "c" * 64


class PortableRecoveryHistoryHandoffTests(unittest.TestCase):
    def setUp(self):
        fx = DurableSignedRecoveryHistoryTests(
            methodName="test_atomic_record_and_full_historical_replay")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        fx.store()
        self.recipients = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key()
                       for k in self.recipients}
        self.bundle = self.export()

    def export(self, **changes):
        args = {
            "path": self.fx.path,
            "independent_head": digest(self.fx.raw),
            "independent_count": 1,
            "independent_sources": [self.fx.source],
            "trusted_archivists": self.fx.roster,
            "nonce": NONCE,
            "recipient_keys": self.recipients,
        }
        args.update(changes)
        return create_handoff(**args)

    def verify(self, bundle=None, **changes):
        raw = self.bundle if bundle is None else bundle
        args = {
            "raw": raw, "independent_bundle_digest": digest(raw),
            "independent_head": digest(self.fx.raw),
            "independent_count": 1,
            "independently_pinned_snapshot_digests": [
                self.fx.source["independent_snapshot_digest"]],
            "independent_sources": [self.fx.source],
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

    def test_roundtrip_replays_original_history(self):
        checked = self.verify()
        self.assertEqual(checked["entries"], 1)
        self.assertEqual(checked["latest_digest"], digest(self.fx.raw))
        self.assertEqual(checked["status"],
                         "VERIFIED_PINNED_PORTABLE_RECOVERY_HISTORY_HANDOFF")
        self.assertEqual(checked["authorization"], "DENY")

    def test_repeatable_deterministic_archive(self):
        self.assertEqual(self.bundle, self.export())

    def test_exact_two_distinct_recipient_identities(self):
        self.assertEqual(self.verify()["recipients"], sorted(self.roster))

    def test_wrong_bundle_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_bundle_digest=ZERO)

    def test_wrong_history_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_head=ZERO)

    def test_wrong_high_water_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_count=0)

    def test_missing_independent_snapshot_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_snapshot_digests=[])

    def test_wrong_independent_snapshot_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_snapshot_digests=[ZERO])

    def test_duplicate_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.export(recipient_keys=(self.recipients[0], self.recipients[0]))

    def test_unknown_recipient_denied(self):
        other = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        changed[public_id(other)] = other
        with self.assertRaises(EvidenceRejected):
            self.verify(trusted_recipients=changed)

    def test_missing_one_receipt_denied(self):
        changed = self.repack(self.bundle, remove=("receipts/02.json",))
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_forged_one_recipient_signature_denied(self):
        with zipfile.ZipFile(BytesIO(self.bundle), "r") as archive:
            receipt = json.loads(archive.read("receipts/01.json"))
        receipt["signature"] = "AA=="
        changed = self.repack(self.bundle, {"receipts/01.json": serialize(receipt)})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_missing_snapshot_denied(self):
        changed = self.repack(
            self.bundle, remove=("snapshots/000001.sqlite",))
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_changed_snapshot_denied(self):
        changed = self.repack(self.bundle, {"snapshots/000001.sqlite": b"not-sqlite"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_changed_historical_ledger_denied(self):
        changed = self.repack(self.bundle, {"recovery-ledger.sqlite": b"not-sqlite"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_extra_member_denied(self):
        changed = self.repack(self.bundle, {"extra.txt": b"unexpected"})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_noncanonical_manifest_denied(self):
        with zipfile.ZipFile(BytesIO(self.bundle), "r") as archive:
            manifest = archive.read("manifest.json")
        changed = self.repack(self.bundle, {"manifest.json": manifest + b" "})
        with self.assertRaises(EvidenceRejected):
            self.verify(bundle=changed)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_changed_external_source_fails_closed(self):
        changed = dict(self.fx.source)
        changed["independent_snapshot_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_sources=[changed])

    def test_portable_verification_does_not_modify_original(self):
        before = self.fx.path.read_bytes()
        source_before = self.fx.source["path"].read_bytes()
        self.verify()
        self.assertEqual(self.fx.path.read_bytes(), before)
        self.assertEqual(self.fx.source["path"].read_bytes(), source_before)


if __name__ == "__main__":
    unittest.main()
