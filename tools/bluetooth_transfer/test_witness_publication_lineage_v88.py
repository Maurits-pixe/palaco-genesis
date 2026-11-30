"""v8.8 publication dossier history: signed replay, forks and rollback."""
import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_dossier_v87 import PublicationDossierTests, NONCE
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_dossier_v87 import (
    propose, acknowledge, record as record_dossier,
    initialize as init_dossier,
)
from witness_publication_lineage_v88 import initialize, append, inspect


class DossierLineageTests(unittest.TestCase):
    def setUp(self):
        self.fx = PublicationDossierTests(methodName="test_dual_signed_dossier")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.fx.store()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "publication-history.sqlite3"
        initialize(self.path)
        self.pin = ZERO
        self.senders = {public_id(self.fx.sender.public_key()):
                        self.fx.sender.public_key()}
        self.receivers = {public_id(self.fx.receiver.public_key()):
                          self.fx.receiver.public_key()}

    def save(self, source=None, nonce=NONCE, sequence=0, previous=ZERO,
             anchor=ZERO, expected=None):
        return append(
            self.path, self.fx.register if source is None else source,
            self.fx.fx.fx.path, nonce, sequence, previous, anchor,
            self.pin if expected is None else expected,
            self.fx.fx.fx.fx.pinned, self.fx.fx.roster,
            self.senders, self.receivers, 0, ZERO, ZERO)

    def read(self, pinned=None, senders=None, receivers=None):
        return inspect(self.path, self.pin if pinned is None else pinned,
                       0, ZERO, ZERO,
                       self.senders if senders is None else senders,
                       self.receivers if receivers is None else receivers,
                       self.fx.fx.roster)

    def second(self):
        external = self.fx.fx
        first = external.fx.pin
        other, nonce = external.fx.additional()
        second = external.fx.save(other, nonce)["latest_digest"]
        external.anchored_sequence = 1
        external.anchored_previous = ZERO
        external.anchored_head = first
        external.anchored_votes = external.votes("ANCHORED", 1, ZERO, first)
        followup_votes = external.votes(
            "PENDING_EXTERNAL_PUBLICATION", 2, first, second)
        next_nonce = "7" * 64
        packet = propose(external.fx.path, next_nonce, 1, ZERO, first,
                         external.anchored_votes, followup_votes,
                         external.fx.fx.pinned, external.roster,
                         self.fx.sender, self.fx.receiver.public_key())
        ack = acknowledge(packet, self.fx.receiver)
        register = self.root / "second-dossier.sqlite3"
        init_dossier(register)
        record_dossier(register, external.fx.path, packet, ack, next_nonce,
                       1, ZERO, first, external.fx.fx.pinned, external.roster,
                       self.fx.sender.public_key(),
                       self.fx.receiver.public_key())
        return register, next_nonce, first

    def test_empty_history(self):
        self.assertEqual(self.read()["sequence"], 0)

    def test_one_verified_dossier(self):
        self.pin = self.save()["latest_digest"]
        result = self.read()
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(result["authorization"], "DENY")

    def test_two_successive_publication_dossiers(self):
        self.pin = self.save()["latest_digest"]
        source, nonce, first = self.second()
        self.pin = self.save(source, nonce, 1, ZERO, first)["latest_digest"]
        self.assertEqual(self.read()["sequence"], 2)

    def test_duplicate_dossier_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_stale_write_anchor_denied(self):
        self.pin = self.save()["latest_digest"]
        source, nonce, first = self.second()
        with self.assertRaises(EvidenceRejected):
            self.save(source, nonce, 1, ZERO, first, expected=ZERO)

    def test_stale_read_anchor_denied(self):
        self.save()
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_wrong_base_anchor_denied(self):
        self.pin = self.save()["latest_digest"]
        with self.assertRaises(EvidenceRejected):
            inspect(self.path, self.pin, 0, ZERO, "f" * 64,
                    self.senders, self.receivers, self.fx.fx.roster)

    def test_missing_dossier_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM dossier_lineage")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_missing_middle_dossier_denied(self):
        self.pin = self.save()["latest_digest"]
        source, nonce, first = self.second()
        self.pin = self.save(source, nonce, 1, ZERO, first)["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM dossier_lineage WHERE sequence=1")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_tampered_event_bytes_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE dossier_lineage SET payload=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_forged_sender_signature_even_with_new_head_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            event = json.loads(con.execute(
                "SELECT payload FROM dossier_lineage").fetchone()[0])
            packet = json.loads(base64.b64decode(event["packet"]))
            packet["signature"] = "AA=="
            event["packet"] = base64.b64encode(serialize(packet)).decode("ascii")
            modified = serialize(event)
            con.execute("UPDATE dossier_lineage SET payload=?,event_digest=?",
                        (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(pinned=digest(modified))

    def test_forged_receiver_ack_even_with_new_head_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            event = json.loads(con.execute(
                "SELECT payload FROM dossier_lineage").fetchone()[0])
            ack = json.loads(base64.b64decode(event["acknowledgment"]))
            ack["signature"] = "AA=="
            event["acknowledgment"] = base64.b64encode(
                serialize(ack)).decode("ascii")
            modified = serialize(event)
            con.execute("UPDATE dossier_lineage SET payload=?,event_digest=?",
                        (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(pinned=digest(modified))

    def test_conflicting_third_historical_anchor_vote_denied(self):
        from witness_external_anchor_v86 import sign as sign_anchor
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            event = json.loads(con.execute(
                "SELECT payload FROM dossier_lineage").fetchone()[0])
            packet = json.loads(base64.b64decode(event["packet"]))
            third = sign_anchor("PENDING_EXTERNAL_PUBLICATION", 1,
                                ZERO, "f" * 64, self.fx.fx.signers[2])
            packet["pending_attestations"].append(base64.b64encode(third).decode("ascii"))
            packet["pending_attestations"].sort()
            event["packet"] = base64.b64encode(serialize(packet)).decode("ascii")
            modified = serialize(event)
            con.execute("UPDATE dossier_lineage SET payload=?,event_digest=?",
                        (modified, digest(modified)))
        with self.assertRaises(EvidenceRejected):
            self.read(pinned=digest(modified))

    def test_unpinned_sender_denied(self):
        self.pin = self.save()["latest_digest"]
        stranger = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.read(senders={public_id(stranger): stranger})

    def test_unpinned_receiver_denied(self):
        self.pin = self.save()["latest_digest"]
        stranger = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(EvidenceRejected):
            self.read(receivers={public_id(stranger): stranger})

    def test_source_dossier_changed_denied(self):
        with sqlite3.connect(self.fx.register) as con:
            con.execute("UPDATE publication_dossiers SET packet=x'0102'")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_missing_source_history_denied(self):
        with sqlite3.connect(self.fx.fx.fx.path) as con:
            con.execute("DELETE FROM archive_custody_lineage")
        with self.assertRaises(EvidenceRejected):
            self.save()

    def test_predecessor_tamper_denied(self):
        self.pin = self.save()["latest_digest"]
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE dossier_lineage SET previous_digest=?", ("f"*64,))
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_whole_db_rollback_detected_by_external_pin(self):
        old = self.path.read_bytes()
        self.pin = self.save()["latest_digest"]
        self.path.write_bytes(old)
        with self.assertRaises(EvidenceRejected):
            self.read()

    def test_prevent_overwriting_existing_register(self):
        with self.assertRaises(EvidenceRejected):
            initialize(self.path)


if __name__ == "__main__":
    unittest.main()
