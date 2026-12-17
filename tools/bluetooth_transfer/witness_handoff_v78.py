"""PALACO Bluetooth v7.8: signed, receiver-bound recovery handoff.

Two independently PINNED Ed25519 identities attest the same DENY-only handoff:
a sender's proposal and a receiver's acknowledgement of its exact bytes.
The pending journal must first pass v7.7 reconciliation and custody quorum.
One local SQLite transaction records the handoff ID and target journal digest
uniquely. This is a reference only: no independent off-device custody,
cross-system atomic commit, trusted time, production release or actual BLE.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_publication_v77 import inspect as inspect_publication

VERSION = "PALACO-BT-CI-RECOVERY-HANDOFF-V1"
ACK_VERSION = "PALACO-BT-CI-RECOVERY-ACK-V1"
PROPOSAL_FIELDS = {"version", "handoff_id", "journal_ordinal", "generation",
                   "previous_digest", "latest_digest", "sender_id", "receiver_id",
                   "decision", "authorization", "signature"}
ACK_FIELDS = {"version", "handoff_sha256", "receiver_id",
              "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE handoffs (
 handoff_id TEXT PRIMARY KEY,
 journal_digest TEXT NOT NULL UNIQUE,
 proposal BLOB NOT NULL,
 acknowledgment BLOB NOT NULL,
 proposal_sha256 TEXT NOT NULL,
 acknowledgment_sha256 TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision='HOLD'),
 authorization TEXT NOT NULL CHECK(authorization='DENY')
);
"""


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def signed_payload(payload: dict, private: Ed25519PrivateKey) -> bytes:
    return serialize({**payload, "signature": base64.b64encode(
        private.sign(serialize(payload))).decode("ascii")})


def signature_valid(raw: bytes, fields: set[str],
                    payload: dict, trusted: Ed25519PublicKey) -> None:
    doc = strictly_parse(raw, fields)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical recovery envelope")
    if {k: v for k, v in doc.items() if k != "signature"} != payload:
        raise EvidenceRejected("recovery evidence binding mismatch")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("signature must be text")
        sig = base64.b64decode(doc["signature"], validate=True)
        if len(sig) != 64:
            raise ValueError("signature must be 64 bytes")
        trusted.verify(sig, serialize(payload))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise EvidenceRejected("recovery handoff signature invalid") from exc


def envelope(handoff_id: str, pending: dict,
             sender: Ed25519PublicKey,
             receiver: Ed25519PublicKey) -> dict:
    check_hex(handoff_id)
    if (type(pending) is not dict or
            pending.get("status") != "PENDING_EXTERNAL_PUBLICATION" or
            pending.get("decision") != "HOLD" or
            pending.get("authorization") != "DENY"):
        raise EvidenceRejected("only pending HOLD journal can be handed off")
    for field in ("previous_digest", "latest_digest"):
        check_hex(pending.get(field))
    ordinal = pending.get("ordinal")
    if type(ordinal) is not int or ordinal < 1:
        raise EvidenceRejected("invalid pending journal ordinal")
    generation = pending.get("generation")
    if type(generation) is not int or generation < 1:
        raise EvidenceRejected("invalid checkpoint generation")
    if public_id(sender) == public_id(receiver):
        raise EvidenceRejected("sender and receiver must be distinct")
    return {"version": VERSION, "handoff_id": handoff_id,
            "journal_ordinal": ordinal, "generation": generation,
            "previous_digest": pending["previous_digest"],
            "latest_digest": pending["latest_digest"],
            "sender_id": public_id(sender), "receiver_id": public_id(receiver),
            "decision": "HOLD", "authorization": "DENY"}


def propose(handoff_id: str, pending: dict,
            sender: Ed25519PrivateKey, receiver: Ed25519PublicKey) -> bytes:
    return signed_payload(envelope(handoff_id, pending,
                                   sender.public_key(), receiver), sender)


def acknowledge(proposal: bytes, receiver: Ed25519PrivateKey) -> bytes:
    doc = strictly_parse(proposal, PROPOSAL_FIELDS)
    if doc["receiver_id"] != public_id(receiver.public_key()):
        raise EvidenceRejected("acknowledging wrong receiver")
    body = {"version": ACK_VERSION, "handoff_sha256": digest(proposal),
            "receiver_id": public_id(receiver.public_key()),
            "decision": "HOLD", "authorization": "DENY"}
    return signed_payload(body, receiver)


def verify(proposal: bytes, acknowledgment: bytes, handoff_id: str,
           pending: dict, sender: Ed25519PublicKey,
           receiver: Ed25519PublicKey) -> dict:
    expected = envelope(handoff_id, pending, sender, receiver)
    signature_valid(proposal, PROPOSAL_FIELDS, expected, sender)
    ack = {"version": ACK_VERSION, "handoff_sha256": digest(proposal),
           "receiver_id": public_id(receiver), "decision": "HOLD",
           "authorization": "DENY"}
    signature_valid(acknowledgment, ACK_FIELDS, ack, receiver)
    return {"handoff_id": handoff_id, "latest_digest": pending["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("recovery handoff register missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("handoff register already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def register(path: Path, journal: Path, external_latest: str,
             pinned_custodians: dict, publication_receipts: list[bytes],
             pinned_publishers: dict, proposal: bytes,
             acknowledgment: bytes, handoff_id: str,
             trusted_sender: Ed25519PublicKey,
             trusted_receiver: Ed25519PublicKey) -> dict:
    # Full historical replay and *all* independent publication signatures
    # must pass before a local, DENY-only registration is attempted.
    pending = inspect_publication(journal, external_latest, pinned_custodians,
                                  publication_receipts, pinned_publishers)
    if pending["status"] != "PENDING_EXTERNAL_PUBLICATION":
        raise EvidenceRejected("only pending publication can be handed off")
    verified = verify(proposal, acknowledgment, handoff_id, pending,
                      trusted_sender, trusted_receiver)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute(
                "SELECT 1 FROM handoffs WHERE handoff_id=? OR journal_digest=?",
                (handoff_id, pending["latest_digest"])
            ).fetchone() is not None:
                raise EvidenceRejected("replayed or conflicting recovery handoff")
            con.execute(
                "INSERT INTO handoffs VALUES (?,?,?,?,?,?,?,?)",
                (handoff_id, pending["latest_digest"], proposal, acknowledgment,
                 digest(proposal), digest(acknowledgment), "HOLD", "DENY"))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate recovery handoff") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return verified


def inspect_register(path: Path, handoff_id: str, expected_journal_digest: str,
                     sender: Ed25519PublicKey,
                     receiver: Ed25519PublicKey) -> dict:
    check_hex(handoff_id)
    check_hex(expected_journal_digest)
    with closing(connect(path)) as con:
        rows = con.execute(
            "SELECT handoff_id,journal_digest,proposal,acknowledgment,"
            "proposal_sha256,acknowledgment_sha256,decision,authorization "
            "FROM handoffs WHERE handoff_id=?", (handoff_id,)).fetchall()
        if len(rows) != 1:
            raise EvidenceRejected("recovery handoff not found")
        ident, journal_digest, proposal, ack, psha, asha, decision, authorization = rows[0]
        if (ident != handoff_id or journal_digest != expected_journal_digest or
                psha != digest(proposal) or asha != digest(ack) or
                decision != "HOLD" or authorization != "DENY"):
            raise EvidenceRejected("recorded recovery handoff changed")
        doc = strictly_parse(proposal, PROPOSAL_FIELDS)
        pending = {"status": "PENDING_EXTERNAL_PUBLICATION",
                   "ordinal": doc["journal_ordinal"],
                   "generation": doc["generation"],
                   "previous_digest": doc["previous_digest"],
                   "latest_digest": expected_journal_digest,
                   "decision": "HOLD", "authorization": "DENY"}
        return verify(proposal, ack, handoff_id, pending, sender, receiver)
