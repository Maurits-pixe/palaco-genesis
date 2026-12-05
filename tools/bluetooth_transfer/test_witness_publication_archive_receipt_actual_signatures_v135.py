"""v13.5 actual historical cryptographic signature participation regressions."""
import json
import sqlite3
import unittest
from io import BytesIO
from pathlib import Path
import tempfile
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_role_coverage_v134 import (
    CompleteHistoricalRoleRosterTests,
)
from witness_publication_archive_receipt_actual_signatures_v135 import (
    _participation, create_participation, verify_participation,
)
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class ActualHistoricalParticipationTests(unittest.TestCase):
    def setUp(self):
        fx = CompleteHistoricalRoleRosterTests(
            methodName="test_complete_roster_verification_hold")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.raw = self.sign()

    def sign(self, **changes):
        args = {
            "v132_digest": digest(self.fx.fx.fx.raw),
            "coverage_digest": digest(self.fx.raw),
            "source": self.fx.source, "source_index": 0,
            "v132_zip": self.fx.fx.fx.raw,
            "governors": self.fx.fx.governors,
        }
        args.update(changes)
        return create_participation(**args)

    def verify(self, raw=None, **changes):
        evidence = self.raw if raw is None else raw
        args = {
            "independent_participation_digest": digest(evidence),
            "coverage": self.fx.raw,
            "independent_coverage_digest": digest(self.fx.raw),
            "v132_zip": self.fx.fx.fx.raw,
            "v132_verification_args": self.fx.fx._v132_args(),
            "original_source_descriptors": self.fx.fx.sources,
            "trusted_genesis": self.fx.fx.fx.genesis,
            "pinned_genesis_digest": self.fx.fx.root,
            "pinned_transition_head": self.fx.fx.fx.head,
            "pinned_transition_count": 1,
            "certificates": self.fx.certificates,
            "independent_certificate_pins": self.fx.pins,
        }
        args.update(changes)
        return verify_participation(evidence, **args)

    def test_real_checkpoint_and_receipt_signatures(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_ACTUAL_HISTORIC_SIGNATURE_PARTICIPATION")
        self.assertEqual(result["signatures"], 4)
        self.assertEqual(result["authorization"], "DENY")

    def test_exact_supported_signature_roles(self):
        roles = {entry["role"] for entry in _participation(self.fx.source, 0, self.fx.fx.fx.raw)}
        self.assertEqual(roles, {"checkpoint_custodians", "receipt_custodians"})

    def test_missing_independent_participation_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_participation_digest=ZERO)

    def test_wrong_coverage_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_coverage_digest=ZERO)

    def test_missing_role_certificate(self):
        changed = dict(self.fx.certificates)
        changed.pop(next(iter(changed)))
        with self.assertRaises(EvidenceRejected):
            self.verify(certificates=changed)

    def test_wrong_role_certificate_pin(self):
        changed = dict(self.fx.pins)
        changed[next(iter(changed))] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(independent_certificate_pins=changed)

    def test_duplicate_governor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(governors=(self.fx.fx.governors[0],) * 2)

    def test_fake_participation_governor_signature(self):
        doc = json.loads(self.raw)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_removed_actual_signature_denied(self):
        doc = json.loads(self.raw)
        doc["participation"].pop()
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_wrong_checkpoint_signature_digest(self):
        doc = json.loads(self.raw)
        doc["participation"][0]["signature_digest"] = ZERO
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(doc))

    def test_checkpoint_signature_missing_in_source(self):
        changed = {**self.fx.source}
        original = json.loads(changed["checkpoint"])
        original["signatures"].pop(next(iter(original["signatures"])))
        changed["checkpoint"] = serialize(original)
        with self.assertRaises(EvidenceRejected):
            self.sign(source=changed)

    @staticmethod
    def _repack_zip(original: bytes, substitutions: dict[str, bytes]) -> bytes:
        with zipfile.ZipFile(BytesIO(original), "r") as source:
            names = source.namelist()
            assert len(names) == len(set(names))
            entries = {name: source.read(name) for name in names}
        entries.update(substitutions)
        output = BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(entries):
                target.writestr(name, entries[name])
        return output.getvalue()

    def _tampered_signed_archive(self, sql: str) -> bytes:
        # The succession table lives in v13.0's embedded succession.sqlite,
        # NOT in the v12.6 split-view conflict journal.
        outer = self.fx.fx.fx.raw
        with zipfile.ZipFile(BytesIO(outer), "r") as z132:
            z131 = z132.read("bundle-v131.zip")
        with zipfile.ZipFile(BytesIO(z131), "r") as z131_archive:
            z130 = z131_archive.read("bundle-v130.zip")
        with zipfile.ZipFile(BytesIO(z130), "r") as z130_archive:
            sqlite_bytes = z130_archive.read("succession.sqlite")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "succession.sqlite"
            path.write_bytes(sqlite_bytes)
            with sqlite3.connect(path) as con:
                con.execute(sql)
            altered = path.read_bytes()
        modified_v130 = self._repack_zip(z130, {"succession.sqlite": altered})
        modified_v131 = self._repack_zip(z131, {"bundle-v130.zip": modified_v130})
        return self._repack_zip(outer, {"bundle-v131.zip": modified_v131})

    def test_missing_original_receipt_row(self):
        changed = self._tampered_signed_archive(
            "DELETE FROM conflict_archive_succession")
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_zip=changed)

    def test_corrupted_original_receipt_payload(self):
        changed = self._tampered_signed_archive(
            "UPDATE conflict_archive_succession SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_zip=changed)

    def test_wrong_governance_epoch(self):
        other = self.fx.fx._v132_args()
        other["checkpoint_sequence"] = 2
        with self.assertRaises(EvidenceRejected):
            self.verify(v132_verification_args=other)

    def test_unapproved_source_graph(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(original_source_descriptors=[])

    def test_noncanonical_participation(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.raw + b" ")


if __name__ == "__main__":
    unittest.main()
