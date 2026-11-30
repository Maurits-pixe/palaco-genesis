"""v8.5 full historical archive custody signatures and rollback regressions."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_archive_custody_v84 import ArchiveCustodyTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_archive_custody_v84 import sign
from witness_archive_custody_lineage_v85 import (
    initialize, append, inspect,
)


class CustodyLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = ArchiveCustodyTests(methodName="test_two_of_three_archive_custody")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "custody-history.sqlite3"
        initialize(self.path)
        self.pin = ZERO

    def save(self, fx=None, nonce=NONCE, expected=None):
        fx = self.fx if fx is None else fx
        return append(
            self.path, fx.register, fx.fx.archive, nonce,
            fx.fx.fx.pin, self.pin if expected is None else expected,
            fx.fx.archive_signer.public_key(), fx.fx.exporters,
            fx.fx.fx.fx.fx.fx.senders, fx.fx.fx.fx.fx.fx.receivers,
            fx.fx.fx.recipients, self.fx.pinned)

    def read(self, latest=None, roster=None):
        return inspect(
            self.path, self.pin if latest is None else latest,
            self.fx.pinned if roster is None else roster)

    def additional(self):
        other = ArchiveCustodyTests(methodName="test_two_of_three_archive_custody")
        other.setUp()
        self.addCleanup(other.doCleanups)
        nonce = "8" * 64
        other.store(receipts=[sign(nonce, other.proof, other.custodians[i])
                              for i in (0, 1)], nonce=nonce)
        # Archive signers can differ across events, but each custodial
        # key must still come from the same independent pinned roster.
        other.custodians = self.fx.custodians
        other.pinned = self.fx.pinned
        # Regenerate the source custody evidence with the trusted shared keys.
        with sqlite3.connect(other.register) as db:
            from witness_archive_custody_v84 import FIELDS as RECEIPT_FIELDS
            new = serialize({"receipts": [
                base64.b64encode(sign(nonce, other.proof, self.fx.custodians[i]))
                .decode("ascii") for i in (0, 1)]})
            db.execute("UPDATE custody SET receipts=?,receipts_sha256=?",
                       (new, digest(new)))
        return other, nonce

    def test_empty_history(self):
        self.assertEqual(self.read()["sequence"], 0)

    def test_one_signed_archive_receipt_set(self):
        self.pin = self.save()["latest_digest"]
        self.assertEqual(self.read()["sequence"], 1)
        self.assertEqual(self.read()["authorization"], "DENY")

    def test_two_independent_archive_events(self):
        self.pin = self.save()["latest_digest"]
        other, nonce = self.additional()
        self.pin = self.save(other, nonce)["latest_digest"]
        self.assertEqual(self.read()["sequence"], 2)

    def test_receipt_replay_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_wrong_high_water_on_append_denied(self):
        self.pin = self.save()["latest_digest"]
        other, nonce = self.additional()
        with self.assertRaises(EvidenceRejected):
            self.save(other, nonce, expected=ZERO)

    def test_wrong_high_water_on_read_denied(self):
        self.save()
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_deleted_history_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM archive_custody_lineage")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_first_event_denied(self):
        self.pin = self.save()["latest_digest"]
        other, nonce = self.additional()
        self.pin = self.save(other, nonce)["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM archive_custody_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_changed_event_bytes_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE archive_custody_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_forged_receipt_with_recomputed_event_hash_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            event = json.loads(db.execute(
                "SELECT payload FROM archive_custody_lineage").fetchone()[0])
            receipt = json.loads(base64.b64decode(event["receipts"][0]))
            receipt["signature"] = "AA=="
            event["receipts"][0] = base64.b64encode(
                serialize(receipt)).decode("ascii")
            altered = serialize(event)
            db.execute("UPDATE archive_custody_lineage SET payload=?,event_digest=?",
                       (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(altered))

    def test_third_conflicting_historical_custodian_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            event = json.loads(db.execute(
                "SELECT payload FROM archive_custody_lineage").fetchone()[0])
            wrong = {k: event[k] for k in (
                "lineage_digest", "manifest_sha256",
                "inventory_sha256", "archive_count")}
            wrong["inventory_sha256"] = "f" * 64
            event["receipts"].append(base64.b64encode(
                sign(event["nonce"], wrong, self.fx.custodians[2])).decode("ascii"))
            altered = serialize(event)
            db.execute("UPDATE archive_custody_lineage SET payload=?,event_digest=?",
                       (altered, digest(altered)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(altered))

    def test_untrusted_custody_roster_denied(self):
        self.pin = self.save()["latest_digest"]
        outsider = Ed25519PrivateKey.generate().public_key()
        wrong = dict(self.fx.pinned)
        first = next(iter(wrong))
        del wrong[first]
        wrong[public_id(outsider)] = outsider
        with self.assertRaises(EvidenceRejected):
            self.read(roster=wrong)

    def test_altered_source_archive_denied(self):
        (self.fx.fx.archive / "receipt-000001" / "bundle"
         / "entry-000001.json").write_bytes(b"{}")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_changed_source_receipts_denied(self):
        with sqlite3.connect(self.fx.register) as db:
            db.execute("UPDATE custody SET receipts=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_predecessor_corrupted_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE archive_custody_lineage SET previous_digest=?",
                       ("f" * 64,))
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_noncanonical_history_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as db:
            original = db.execute(
                "SELECT payload FROM archive_custody_lineage").fetchone()[0]
            changed = original + b" "
            db.execute("UPDATE archive_custody_lineage SET payload=?,event_digest=?",
                       (changed, digest(changed)))
        with self.assertRaises(EvidenceRejected):
            self.read(latest=digest(changed))

    def test_database_restoration_detected_by_external_pin(self):
        earlier = self.path.read_bytes()
        self.pin = self.save()["latest_digest"]
        self.path.write_bytes(earlier)
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_no_register_overwrite(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
