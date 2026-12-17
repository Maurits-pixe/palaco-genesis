"""PALACO Bluetooth v8.7: dual-signed external anchor handoff dossier.

A sender signs a canonical packet binding the independently pinned ANCHORED
checkpoint, the exactly-one-event PENDING successor, both complete 2/3 Ed25519
attestation sets, a unique nonce and a specific receiver identity. The receiver
acknowledges the EXACT signed sender packet hash.

The local create-once register refuses duplicate nonce, successor, or pending
predecessor, even when a different nonce is proposed. The full v8.5 lineage
and every v8.6 witness are rechecked at registration and readback.

HOLD/DENY only; this is NOT independent publication, permission to advance
an external anchor, remote custody, Bluetooth I/O, or a cross-system commit.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_external_anchor_v86 import (
    FIELDS as ANCHOR_FIELDS, inspect as inspect_succession,
)

VERSION = "PALACO-BT-CI-ANCHOR-PUBLICATION-HANDOFF-V1"
ACK_VERSION = "PALACO-BT-CI-ANCHOR-PUBLICATION-ACK-V1"
FIELDS = {"version", "nonce", "anchor_sequence", "anchor_previous",
          "anchor_digest", "pending_sequence", "pending_digest",
          "anchored_attestations", "pending_attestations",
          "sender_id", "receiver_id", "decision", "authorization", "signature"}
ACK_FIELDS = {"version", "nonce", "packet_sha256", "receiver_id",
              "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE publication_dossiers (
 nonce TEXT PRIMARY KEY,
 anchor_digest TEXT NOT NULL UNIQUE,
 pending_digest TEXT NOT NULL UNIQUE,
 packet BLOB NOT NULL,
 acknowledgment BLOB NOT NULL,
 packet_sha256 TEXT NOT NULL UNIQUE,
 acknowledgment_sha256 TEXT NOT NULL UNIQUE,
 decision TEXT NOT NULL CHECK(decision='HOLD'),
 authorization TEXT NOT NULL CHECK(authorization='DENY')
);
"""


def ordered_attestations(attestations: list[bytes]) -> list[str]:
    if type(attestations) is not list or not 2 <= len(attestations) <= 3:
        raise EvidenceRejected("anchor attestation set invalid")
    observed = []
    for raw in attestations:
        if type(raw) is not bytes:
            raise EvidenceRejected("anchor attestation not bytes")
        doc = strictly_parse(raw, ANCHOR_FIELDS)
        if serialize(doc) != raw or type(doc["signer_id"]) is not str:
            raise EvidenceRejected("noncanonical anchor attestation")
        observed.append((doc["signer_id"], base64.b64encode(raw).decode("ascii")))
    observed.sort(key=lambda pair: pair[0])
    if len({identity for identity, _ in observed}) != len(observed):
        raise EvidenceRejected("repeated anchor attestation signer")
    return [encoded for _, encoded in observed]


def decode_attestations(values: object) -> list[bytes]:
    if type(values) is not list or not 2 <= len(values) <= 3:
        raise EvidenceRejected("invalid dossier attestation list")
    decoded = []
    for value in values:
        if type(value) is not str:
            raise EvidenceRejected("invalid dossier signature encoding")
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid dossier signature base64") from exc
        decoded.append(raw)
    if ordered_attestations(decoded) != values:
        raise EvidenceRejected("dossier attestations must be canonical order")
    return decoded


def inspect_pending(journal: Path, anchor_sequence: int,
                    anchor_previous: str, anchor_digest: str,
                    anchored: list[bytes], pending: list[bytes],
                    pinned_custodians: dict[str, Ed25519PublicKey],
                    pinned_anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    state = inspect_succession(
        journal, anchor_sequence, anchor_digest, anchor_previous,
        anchored, pending, pinned_custodians, pinned_anchor_signers)
    if state["status"] != "PENDING_EXTERNAL_PUBLICATION":
        raise EvidenceRejected("only pending publication can be handed off")
    return state


def packet_body(nonce: str, sequence: int, anchor_previous: str,
                anchor_digest: str, pending_state: dict,
                anchored: list[bytes], pending: list[bytes],
                sender: Ed25519PublicKey, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    check_hex(anchor_previous)
    check_hex(anchor_digest)
    if type(sequence) is not int or sequence < 0 or sequence >= 10000:
        raise EvidenceRejected("invalid anchored sequence")
    if (type(pending_state) is not dict or
            pending_state.get("status") != "PENDING_EXTERNAL_PUBLICATION" or
            pending_state.get("sequence") != sequence + 1 or
            pending_state.get("previous_digest") != anchor_digest or
            pending_state.get("decision") != "HOLD" or
            pending_state.get("authorization") != "DENY"):
        raise EvidenceRejected("untrusted pending state")
    latest = pending_state["latest_digest"]
    check_hex(latest)
    if latest == anchor_digest:
        raise EvidenceRejected("nonadvancing publication")
    if public_id(sender) == public_id(receiver):
        raise EvidenceRejected("sender and receiver cannot be same identity")
    return {
        "version": VERSION, "nonce": nonce,
        "anchor_sequence": sequence, "anchor_previous": anchor_previous,
        "anchor_digest": anchor_digest,
        "pending_sequence": sequence + 1, "pending_digest": latest,
        "anchored_attestations": ordered_attestations(anchored),
        "pending_attestations": ordered_attestations(pending),
        "sender_id": public_id(sender), "receiver_id": public_id(receiver),
        "decision": "HOLD", "authorization": "DENY"}


def _verify_signature(raw: bytes, fields: set[str],
                      body: dict, signer: Ed25519PublicKey) -> None:
    doc = strictly_parse(raw, fields)
    if serialize(doc) != raw or {
            key: value for key, value in doc.items() if key != "signature"} != body:
        raise EvidenceRejected("handoff evidence is noncanonical or misbound")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("signature type")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("signature length")
        signer.verify(signature, serialize(body))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("handoff dossier signature invalid") from exc


def propose(journal: Path, nonce: str, sequence: int, anchor_previous: str,
            anchor_digest: str, anchored: list[bytes], pending: list[bytes],
            custodians: dict[str, Ed25519PublicKey],
            anchor_signers: dict[str, Ed25519PublicKey],
            sender: Ed25519PrivateKey, receiver: Ed25519PublicKey) -> bytes:
    state = inspect_pending(journal, sequence, anchor_previous, anchor_digest,
                            anchored, pending, custodians, anchor_signers)
    body = packet_body(nonce, sequence, anchor_previous, anchor_digest, state,
                       anchored, pending, sender.public_key(), receiver)
    return serialize({**body, "signature": base64.b64encode(
        sender.sign(serialize(body))).decode("ascii")})


def acknowledge(packet: bytes, receiver: Ed25519PrivateKey) -> bytes:
    doc = strictly_parse(packet, FIELDS)
    if serialize(doc) != packet or doc["receiver_id"] != public_id(receiver.public_key()):
        raise EvidenceRejected("packet not addressed to this receiver")
    ack_body = {"version": ACK_VERSION, "nonce": doc["nonce"],
                "packet_sha256": digest(packet),
                "receiver_id": public_id(receiver.public_key()),
                "decision": "HOLD", "authorization": "DENY"}
    return serialize({**ack_body, "signature": base64.b64encode(
        receiver.sign(serialize(ack_body))).decode("ascii")})


def verify(journal: Path, packet: bytes, acknowledgment: bytes,
           nonce: str, anchor_sequence: int, anchor_previous: str,
           anchor_digest: str,
           custodians: dict[str, Ed25519PublicKey],
           anchor_signers: dict[str, Ed25519PublicKey],
           sender: Ed25519PublicKey, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    doc = strictly_parse(packet, FIELDS)
    if serialize(doc) != packet:
        raise EvidenceRejected("noncanonical handoff dossier")
    anchored = decode_attestations(doc["anchored_attestations"])
    pending = decode_attestations(doc["pending_attestations"])
    state = inspect_pending(journal, anchor_sequence, anchor_previous,
                            anchor_digest, anchored, pending, custodians, anchor_signers)
    expected = packet_body(nonce, anchor_sequence, anchor_previous, anchor_digest,
                           state, anchored, pending, sender, receiver)
    _verify_signature(packet, FIELDS, expected, sender)
    ack_body = {"version": ACK_VERSION, "nonce": nonce,
                "packet_sha256": digest(packet),
                "receiver_id": public_id(receiver),
                "decision": "HOLD", "authorization": "DENY"}
    _verify_signature(acknowledgment, ACK_FIELDS, ack_body, receiver)
    return {"status": "PENDING_PUBLICATION_HANDOFF", "nonce": nonce,
            "anchor_digest": anchor_digest, "pending_digest": state["latest_digest"],
            "packet_sha256": digest(packet), "decision": "HOLD",
            "authorization": "DENY"}


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("publication dossier register already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("publication dossier register unavailable")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def record(path: Path, journal: Path, packet: bytes, acknowledgment: bytes,
           nonce: str, anchor_sequence: int, anchor_previous: str,
           anchor_digest: str, custodians: dict[str, Ed25519PublicKey],
           anchor_signers: dict[str, Ed25519PublicKey],
           sender: Ed25519PublicKey, receiver: Ed25519PublicKey) -> dict:
    result = verify(journal, packet, acknowledgment, nonce, anchor_sequence,
                    anchor_previous, anchor_digest, custodians, anchor_signers,
                    sender, receiver)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute(
                "SELECT 1 FROM publication_dossiers WHERE nonce=? OR "
                "anchor_digest=? OR pending_digest=?",
                (nonce, anchor_digest, result["pending_digest"])).fetchone():
                raise EvidenceRejected("replayed or competing publication dossier")
            con.execute(
                "INSERT INTO publication_dossiers VALUES (?,?,?,?,?,?,?,?,?)",
                (nonce, anchor_digest, result["pending_digest"], packet,
                 acknowledgment, result["packet_sha256"], digest(acknowledgment),
                 "HOLD", "DENY"))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("conflicting publication registration") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return result


def inspect_record(path: Path, journal: Path, nonce: str,
                   anchor_sequence: int, anchor_previous: str, anchor_digest: str,
                   custodians: dict[str, Ed25519PublicKey],
                   anchor_signers: dict[str, Ed25519PublicKey],
                   sender: Ed25519PublicKey, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    with closing(connect(path)) as con:
        records = con.execute(
            "SELECT anchor_digest,pending_digest,packet,acknowledgment,"
            "packet_sha256,acknowledgment_sha256,decision,authorization "
            "FROM publication_dossiers WHERE nonce=?", (nonce,)).fetchall()
        if len(records) != 1:
            raise EvidenceRejected("dossier not recorded")
        external, latest, packet, ack, psha, asha, decision, auth = records[0]
        if (external != anchor_digest or type(packet) is not bytes
                or type(ack) is not bytes or digest(packet) != psha
                or digest(ack) != asha or decision != "HOLD" or auth != "DENY"):
            raise EvidenceRejected("stored dossier has been modified")
        result = verify(journal, packet, ack, nonce, anchor_sequence,
                        anchor_previous, anchor_digest, custodians,
                        anchor_signers, sender, receiver)
        if result["pending_digest"] != latest:
            raise EvidenceRejected("stored dossier pending digest changed")
        return result
