"""PALACO Bluetooth v8.8: hash-linked publication handoff dossier history.

Full receiver/sender and anchor 2-of-3 attestation verification of EVERY
historical v8.7 packet. History starts at a separately pinned base checkpoint
and each subsequent sender packet must connect to the preceding successor.
Compare-and-swap appends enforce a caller-retained history high-water digest.

Each new append first rechecks the v8.7 source register against the current
complete v8.5 custody journal. Historical replay checks only signed dossier
records, not continuing remote availability of their original archive files.
This is neither publication, independent off-device storage, nor a release
gate: all results remain HOLD/DENY.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_external_anchor_v86 import verify_quorum
from witness_publication_dossier_v87 import (
    FIELDS as PACKET_FIELDS, ACK_FIELDS, _verify_signature, packet_body,
    decode_attestations, connect as source_connect,
    inspect_record as source_inspect,
)

VERSION = "PALACO-BT-CI-PUBLICATION-DOSSIER-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "anchor_sequence", "anchor_previous", "anchor_digest",
          "pending_digest", "sender_id", "receiver_id",
          "packet", "acknowledgment", "decision", "authorization"}
SCHEMA = """
CREATE TABLE dossier_lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 previous_digest TEXT NOT NULL,
 nonce TEXT NOT NULL UNIQUE,
 anchor_digest TEXT NOT NULL UNIQUE,
 pending_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""
MAX_EVENTS = 1000


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("publication dossier lineage missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("publication dossier lineage already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def roster(pinned: dict[str, Ed25519PublicKey]) -> None:
    if (type(pinned) is not dict or not pinned
            or any(public_id(key) != identity for identity, key in pinned.items())):
        raise EvidenceRejected("independent identity roster invalid")


def _decode(value: object) -> bytes:
    if type(value) is not str:
        raise EvidenceRejected("dossier evidence encoding invalid")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise EvidenceRejected("dossier evidence base64 invalid") from exc
    if not raw or len(raw) > 8192:
        raise EvidenceRejected("historical dossier exceeds byte limit")
    return raw


def _verify_event(event: dict, senders: dict[str, Ed25519PublicKey],
                  receivers: dict[str, Ed25519PublicKey],
                  anchor_signers: dict[str, Ed25519PublicKey]) -> None:
    identity = event["sender_id"]
    receiver_id = event["receiver_id"]
    if (type(identity) is not str or identity not in senders
            or type(receiver_id) is not str or receiver_id not in receivers):
        raise EvidenceRejected("unknown dossier sender or receiver")
    sender, receiver = senders[identity], receivers[receiver_id]
    packet = _decode(event["packet"])
    ack = _decode(event["acknowledgment"])
    doc = strictly_parse(packet, PACKET_FIELDS)
    if serialize(doc) != packet:
        raise EvidenceRejected("noncanonical historic dossier")
    if (doc["sender_id"] != identity or doc["receiver_id"] != receiver_id
            or doc["nonce"] != event["nonce"]
            or doc["anchor_sequence"] != event["anchor_sequence"]
            or doc["anchor_previous"] != event["anchor_previous"]
            or doc["anchor_digest"] != event["anchor_digest"]
            or doc["pending_digest"] != event["pending_digest"]):
        raise EvidenceRejected("dossier history changes original packet context")
    anchor_votes = decode_attestations(doc["anchored_attestations"])
    pending_votes = decode_attestations(doc["pending_attestations"])
    verify_quorum("ANCHORED", event["anchor_sequence"],
                  event["anchor_previous"], event["anchor_digest"],
                  anchor_votes, anchor_signers)
    verify_quorum("PENDING_EXTERNAL_PUBLICATION",
                  event["anchor_sequence"] + 1, event["anchor_digest"],
                  event["pending_digest"], pending_votes, anchor_signers)
    pending = {"status": "PENDING_EXTERNAL_PUBLICATION",
               "sequence": event["anchor_sequence"] + 1,
               "previous_digest": event["anchor_digest"],
               "latest_digest": event["pending_digest"],
               "decision": "HOLD", "authorization": "DENY"}
    expected = packet_body(
        event["nonce"], event["anchor_sequence"], event["anchor_previous"],
        event["anchor_digest"], pending, anchor_votes, pending_votes,
        sender, receiver)
    _verify_signature(packet, PACKET_FIELDS, expected, sender)
    acknowledgement = {"version": "PALACO-BT-CI-ANCHOR-PUBLICATION-ACK-V1",
                       "nonce": event["nonce"], "packet_sha256": digest(packet),
                       "receiver_id": receiver_id, "decision": "HOLD",
                       "authorization": "DENY"}
    _verify_signature(ack, ACK_FIELDS, acknowledgement, receiver)


def replay(con: sqlite3.Connection, pinned_history_head: str,
           base_sequence: int, base_previous: str, base_head: str,
           pinned_senders: dict[str, Ed25519PublicKey],
           pinned_receivers: dict[str, Ed25519PublicKey],
           pinned_anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(pinned_history_head)
    check_hex(base_previous)
    check_hex(base_head)
    if type(base_sequence) is not int or not 0 <= base_sequence < 10000:
        raise EvidenceRejected("independent base sequence invalid")
    roster(pinned_senders)
    roster(pinned_receivers)
    if (type(pinned_anchor_signers) is not dict or
            len(pinned_anchor_signers) != 3):
        raise EvidenceRejected("three independent anchor signer keys required")
    roster(pinned_anchor_signers)
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,anchor_digest,pending_digest,"
        "payload,event_digest FROM dossier_lineage ORDER BY sequence").fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("dossier history capacity exceeded")
    previous = ZERO
    predecessor = base_previous
    head = base_head
    seq = base_sequence
    seen_nonce: set[str] = set()
    seen_anchor: set[str] = set()
    seen_pending: set[str] = set()
    for expected_seq, (ordinal, prior, nonce, anchored, successor,
                       raw, hashed) in enumerate(rows, 1):
        if (type(ordinal) is not int or ordinal != expected_seq or
                prior != previous or type(raw) is not bytes or digest(raw) != hashed):
            raise EvidenceRejected("missing or modified dossier event")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw or doc["version"] != VERSION:
            raise EvidenceRejected("noncanonical dossier history")
        if (type(doc["sequence"]) is not int or doc["sequence"] != ordinal
                or doc["previous_digest"] != prior
                or doc["nonce"] != nonce or doc["anchor_digest"] != anchored
                or doc["pending_digest"] != successor
                or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
            raise EvidenceRejected("dossier row diverges from signed history")
        for field in ("nonce", "anchor_previous", "anchor_digest", "pending_digest"):
            check_hex(doc[field])
        check_hex(hashed)
        if (type(doc["anchor_sequence"]) is not int or
                doc["anchor_sequence"] != seq or
                doc["anchor_previous"] != predecessor or anchored != head or
                anchored == successor):
            raise EvidenceRejected("dossier succession fork or missing transition")
        if nonce in seen_nonce or anchored in seen_anchor or successor in seen_pending:
            raise EvidenceRejected("replayed or conflicting historical dossier")
        _verify_event(doc, pinned_senders, pinned_receivers,
                      pinned_anchor_signers)
        seen_nonce.add(nonce)
        seen_anchor.add(anchored)
        seen_pending.add(successor)
        previous = hashed
        predecessor = anchored
        head = successor
        seq += 1
    if previous != pinned_history_head:
        raise EvidenceRejected("publication dossier history rolled back or forked")
    return {"sequence": len(rows), "latest_digest": previous,
            "last_anchor_sequence": seq, "last_anchor_digest": head,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, pinned_history_head: str,
            base_sequence: int, base_previous: str, base_head: str,
            senders: dict[str, Ed25519PublicKey],
            receivers: dict[str, Ed25519PublicKey],
            anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, pinned_history_head, base_sequence,
                        base_previous, base_head, senders, receivers,
                        anchor_signers)
        con.execute("COMMIT")
        return result


def append(path: Path, source_register: Path, source_journal: Path,
           nonce: str, anchor_sequence: int, anchor_previous: str,
           anchor_digest: str, expected_history_head: str,
           pinned_custodians: dict[str, Ed25519PublicKey],
           pinned_anchor_signers: dict[str, Ed25519PublicKey],
           senders: dict[str, Ed25519PublicKey],
           receivers: dict[str, Ed25519PublicKey],
           base_sequence: int, base_previous: str, base_head: str) -> dict:
    check_hex(nonce)
    check_hex(anchor_digest)
    with closing(source_connect(source_register)) as src:
        src.execute("BEGIN")
        row = src.execute(
            "SELECT packet,acknowledgment FROM publication_dossiers "
            "WHERE nonce=? AND anchor_digest=?", (nonce, anchor_digest)).fetchone()
        if row is None or type(row[0]) is not bytes or type(row[1]) is not bytes:
            raise EvidenceRejected("source publication dossier missing")
        packet, ack = row
        doc = strictly_parse(packet, PACKET_FIELDS)
        sender_id, receiver_id = doc["sender_id"], doc["receiver_id"]
        if (type(sender_id) is not str or sender_id not in senders or
                type(receiver_id) is not str or receiver_id not in receivers):
            raise EvidenceRejected("untrusted source dossier identities")
        source_inspect(source_register, source_journal, nonce, anchor_sequence,
                       anchor_previous, anchor_digest, pinned_custodians,
                       pinned_anchor_signers, senders[sender_id],
                       receivers[receiver_id])
        src.execute("COMMIT")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, expected_history_head, base_sequence,
                           base_previous, base_head, senders, receivers,
                           pinned_anchor_signers)
            if prior["sequence"] >= MAX_EVENTS:
                raise EvidenceRejected("dossier lineage at capacity")
            event = {"version": VERSION, "sequence": prior["sequence"] + 1,
                     "previous_digest": prior["latest_digest"],
                     "nonce": nonce, "anchor_sequence": anchor_sequence,
                     "anchor_previous": anchor_previous,
                     "anchor_digest": anchor_digest,
                     "pending_digest": doc["pending_digest"],
                     "sender_id": sender_id, "receiver_id": receiver_id,
                     "packet": base64.b64encode(packet).decode("ascii"),
                     "acknowledgment": base64.b64encode(ack).decode("ascii"),
                     "decision": "HOLD", "authorization": "DENY"}
            if (anchor_sequence != prior["last_anchor_sequence"]
                    or anchor_digest != prior["last_anchor_digest"]):
                raise EvidenceRejected("out-of-order or competing publication dossier")
            _verify_event(event, senders, receivers, pinned_anchor_signers)
            raw = serialize(event)
            if len(raw) > 24000:
                raise EvidenceRejected("signed dossier history record exceeds limit")
            event_hash = digest(raw)
            con.execute(
                "INSERT INTO dossier_lineage VALUES (?,?,?,?,?,?,?)",
                (event["sequence"], prior["latest_digest"], nonce,
                 anchor_digest, doc["pending_digest"], raw, event_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting publication dossier") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"sequence": event["sequence"], "latest_digest": event_hash,
            "decision": "HOLD", "authorization": "DENY"}
