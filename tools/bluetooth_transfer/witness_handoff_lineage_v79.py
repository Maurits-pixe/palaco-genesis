"""PALACO Bluetooth v7.9 — signed handoff lineage audit (reference only).

An append-only local SQLite journal links complete v7.8 sender proposals and
receiver acknowledgements. Verification replays *every* signature against
caller-pinned identity rosters and compares the final journal digest with an
independently retained reference. No self-issued trust or release authority.

This is NOT remote custody, a tamper-proof database, or a cross-system atomic
commit. Rollback of both local file and external high-watermark is not detected.
All states remain HOLD/DENY; no BLE, merge, or rollout.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_v78 import (
    PROPOSAL_FIELDS, connect as connect_handoff,
    digest, inspect_register, verify,
)

ZERO = "0" * 64
VERSION = "PALACO-BT-CI-HANDOFF-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "handoff_id",
          "journal_digest", "sender_id", "receiver_id", "proposal",
          "acknowledgment", "decision", "authorization"}
SCHEMA = """
CREATE TABLE lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 previous_digest TEXT NOT NULL,
 handoff_id TEXT NOT NULL UNIQUE,
 journal_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("handoff lineage missing or unsafe")
    connection = sqlite3.connect(path, isolation_level=None, timeout=5)
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    return connection


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("handoff lineage already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as connection:
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.executescript(SCHEMA)


def decode_field(value: object) -> bytes:
    if type(value) is not str:
        raise EvidenceRejected("invalid encoded transfer evidence")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid transfer encoding") from exc
    if not decoded or len(decoded) > 8192:
        raise EvidenceRejected("transfer evidence exceeds limits")
    return decoded


def replay(connection: sqlite3.Connection, pinned_latest_digest: str,
           pinned_senders: dict[str, Ed25519PublicKey],
           pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(pinned_latest_digest)
    if type(pinned_senders) is not dict or type(pinned_receivers) is not dict:
        raise EvidenceRejected("independent handoff key rosters required")
    if not pinned_senders or not pinned_receivers or any(
            public_id(key) != identity for roster in
            (pinned_senders, pinned_receivers) for identity, key in roster.items()):
        raise EvidenceRejected("invalid pinned handoff identities")
    rows = connection.execute(
        "SELECT sequence,previous_digest,handoff_id,journal_digest,payload,"
        "event_digest FROM lineage ORDER BY sequence").fetchall()
    if len(rows) > 10000:
        raise EvidenceRejected("handoff lineage capacity exceeded")
    previous = ZERO
    seen_handoff = set()
    seen_target = set()
    for expected, (sequence, predecessor, handoff_id, journal_digest,
                   raw, event_digest) in enumerate(rows, 1):
        if type(sequence) is not int or sequence != expected or predecessor != previous:
            raise EvidenceRejected("handoff lineage missing or reordered")
        if type(raw) is not bytes or digest(raw) != event_digest:
            raise EvidenceRejected("handoff lineage payload changed")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical handoff lineage")
        if (doc["version"] != VERSION or type(doc["sequence"]) is not int
                or doc["sequence"] != expected
                or doc["previous_digest"] != predecessor
                or doc["handoff_id"] != handoff_id
                or doc["journal_digest"] != journal_digest
                or doc["decision"] != "HOLD"
                or doc["authorization"] != "DENY"):
            raise EvidenceRejected("handoff lineage metadata mismatch")
        check_hex(handoff_id)
        check_hex(journal_digest)
        check_hex(event_digest)
        if handoff_id in seen_handoff or journal_digest in seen_target:
            raise EvidenceRejected("replayed or conflicting handoff target")
        seen_handoff.add(handoff_id)
        seen_target.add(journal_digest)
        sender_id = doc["sender_id"]
        receiver_id = doc["receiver_id"]
        if (type(sender_id) is not str or sender_id not in pinned_senders
                or type(receiver_id) is not str or receiver_id not in pinned_receivers):
            raise EvidenceRejected("untrusted handoff signer")
        proposal = decode_field(doc["proposal"])
        acknowledgment = decode_field(doc["acknowledgment"])
        original = strictly_parse(proposal, PROPOSAL_FIELDS)
        if (original["sender_id"] != sender_id
                or original["receiver_id"] != receiver_id):
            raise EvidenceRejected("handshake signer identity mismatch")
        pending = {"status": "PENDING_EXTERNAL_PUBLICATION",
                   "ordinal": original["journal_ordinal"],
                   "generation": original["generation"],
                   "previous_digest": original["previous_digest"],
                   "latest_digest": journal_digest,
                   "decision": "HOLD", "authorization": "DENY"}
        verify(proposal, acknowledgment, handoff_id, pending,
               pinned_senders[sender_id], pinned_receivers[receiver_id])
        previous = event_digest
    if previous != pinned_latest_digest:
        raise EvidenceRejected("lineage rolled back or diverged from external anchor")
    return {"sequence": len(rows), "latest_digest": previous,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_latest_digest: str,
            pinned_senders: dict[str, Ed25519PublicKey],
            pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as connection:
        connection.execute("BEGIN")
        result = replay(connection, independently_pinned_latest_digest,
                        pinned_senders, pinned_receivers)
        connection.execute("COMMIT")
        return result


def append(path: Path, source_handoff_register: Path,
           handoff_id: str, journal_digest: str,
           independently_pinned_expected_digest: str,
           pinned_senders: dict[str, Ed25519PublicKey],
           pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(handoff_id)
    check_hex(journal_digest)
    with closing(connect_handoff(source_handoff_register)) as source:
        source.execute("BEGIN")
        record = source.execute(
            "SELECT proposal,acknowledgment FROM handoffs WHERE handoff_id=? "
            "AND journal_digest=?", (handoff_id, journal_digest)).fetchone()
        if record is None:
            raise EvidenceRejected("verified source handoff unavailable")
        proposal, acknowledgment = record
        doc = strictly_parse(proposal, PROPOSAL_FIELDS)
        sender_id, receiver_id = doc["sender_id"], doc["receiver_id"]
        if (type(sender_id) is not str or type(receiver_id) is not str
                or sender_id not in pinned_senders
                or receiver_id not in pinned_receivers):
            raise EvidenceRejected("source signers not independently pinned")
        inspect_register(source_handoff_register, handoff_id, journal_digest,
                         pinned_senders[sender_id], pinned_receivers[receiver_id])
        source.execute("COMMIT")
    with closing(connect(path)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            current = replay(connection, independently_pinned_expected_digest,
                             pinned_senders, pinned_receivers)
            if current["sequence"] >= 10000:
                raise EvidenceRejected("lineage capacity reached")
            payload = {"version": VERSION, "sequence": current["sequence"] + 1,
                       "previous_digest": current["latest_digest"],
                       "handoff_id": handoff_id, "journal_digest": journal_digest,
                       "sender_id": sender_id, "receiver_id": receiver_id,
                       "proposal": base64.b64encode(proposal).decode("ascii"),
                       "acknowledgment": base64.b64encode(acknowledgment).decode("ascii"),
                       "decision": "HOLD", "authorization": "DENY"}
            raw = serialize(payload)
            if len(raw) > 8192:
                raise EvidenceRejected("lineage record too large")
            new_digest = digest(raw)
            connection.execute(
                "INSERT INTO lineage VALUES (?,?,?,?,?,?)",
                (current["sequence"] + 1, current["latest_digest"],
                 handoff_id, journal_digest, raw, new_digest))
            connection.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise EvidenceRejected("duplicate handoff or conflicting journal target") from exc
        except Exception:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
    return {"sequence": current["sequence"] + 1,
            "latest_digest": new_digest, "decision": "HOLD",
            "authorization": "DENY"}
