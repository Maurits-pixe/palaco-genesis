"""v14.5 independently pinned one-step, dual-recipient checkpoint transfer."""
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_recovery_handoff_registry_v144 import (
    SignedPortableRecoveryHandoffRegistryTests,
)
from witness_publication_archive_receipt_recovery_handoff_checkpoint_v145 import (
    create_checkpoint, verify_checkpoint,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class DualRecipientRecoveryCheckpointTests(unittest.TestCase):
    def setUp(self):
        fixture = SignedPortableRecoveryHandoffRegistryTests(
            methodName="test_atomic_first_handoff_and_replay")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx = fixture
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.prior_path = root / "prior.sqlite"
        self.next_path = root / "next.sqlite"
        shutil.copy2(fixture.path, self.prior_path)
        fixture.store()
        shutil.copy2(fixture.path, self.next_path)
        self.recipients = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key()
                       for k in self.recipients}
        self.raw = self.sign()

    def args(self):
        fx = self.fx
        return dict(
            prior_path=self.prior_path,
            next_path=self.next_path,
            prior_database_digest=digest(self.prior_path.read_bytes()),
            next_database_digest=digest(self.next_path.read_bytes()),
            prior_head=ZERO, next_head=digest(fx.raw),
            prior_count=0, next_count=1,
            prior_sources=[], next_sources=[fx.source],
            trusted_archivists=fx.roster, nonce=NONCE)

    def sign(self, **changes):
        args = self.args()
        args.update(changes)
        return create_checkpoint(**args, recipients=self.recipients)

    def verify(self, raw=None, **changes):
        signed = self.raw if raw is None else raw
        args = self.args()
        args.update(changes)
        return verify_checkpoint(signed, digest(signed),
                                 **args, independently_trusted_recipients=self.roster)

    def test_exact_signed_single_successor(self):
        result = self.verify()
        self.assertEqual(result["status"],
                         "VERIFIED_PINNED_DUAL_RECIPIENT_RECOVERY_REGISTRY_CHECKPOINT")
        self.assertEqual(result["next_count"], 1)
        self.assertEqual(result["prior_count"], 0)
        self.assertEqual(result["authorization"], "DENY")

    def test_two_distinct_original_recipient_signatures(self):
        document = json.loads(self.raw)
        self.assertEqual(set(document["signatures"]), set(self.roster))

    def test_deterministic_checkpoint(self):
        self.assertEqual(self.raw, self.sign())

    def test_missing_independent_checkpoint_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            verify_checkpoint(
                self.raw, ZERO, **self.args(),
                independently_trusted_recipients=self.roster)

    def test_wrong_old_database_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_database_digest="f" * 64)

    def test_wrong_new_database_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_database_digest="f" * 64)

    def test_wrong_prior_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_head="f" * 64)

    def test_wrong_next_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_head=ZERO)

    def test_missing_old_snapshot_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(prior_path=self.prior_path.parent / "missing.sqlite")

    def test_same_snapshot_does_not_count_as_transition(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_path=self.prior_path)

    def test_wrong_successor_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_count=2)

    def test_missing_original_portable_archive_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(next_sources=[])

    def test_missing_original_archive_bytes_denied(self):
        altered = dict(self.fx.source)
        altered["raw"] = b""
        with self.assertRaises(EvidenceRejected):
            self.verify(next_sources=[altered])

    def test_modified_signed_successor_denied(self):
        with sqlite3.connect(self.next_path) as con:
            con.execute("UPDATE recovery_handoff_events SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_new_registry_rollback_denied(self):
        with sqlite3.connect(self.next_path) as con:
            con.execute("DELETE FROM recovery_handoff_events")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_missing_one_recipient_signature_denied(self):
        document = json.loads(self.raw)
        document["signatures"].pop(next(iter(document["signatures"])))
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_forged_one_recipient_signature_denied(self):
        document = json.loads(self.raw)
        document["signatures"][next(iter(document["signatures"]))] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=serialize(document))

    def test_wrong_recipient_identity_denied(self):
        outsider = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        changed[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            verify_checkpoint(
                self.raw, digest(self.raw), **self.args(),
                independently_trusted_recipients=changed)

    def test_duplicate_recipient_denied(self):
        with self.assertRaises(EvidenceRejected):
            create_checkpoint(**self.args(),
                              recipients=(self.recipients[0], self.recipients[0]))

    def test_unsettled_sqlite_sidecar_denied(self):
        journal = Path(str(self.next_path) + "-journal")
        journal.write_bytes(b"unfinished transaction")
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_no_modification_of_active_original(self):
        prior = self.prior_path.read_bytes()
        next_blob = self.next_path.read_bytes()
        self.verify()
        self.assertEqual(prior, self.prior_path.read_bytes())
        self.assertEqual(next_blob, self.next_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
