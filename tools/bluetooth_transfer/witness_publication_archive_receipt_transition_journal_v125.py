"""PALACO Bluetooth v12.5: witness-acknowledged epoch-transition checkpoint journal.

Offline, fail-closed reference. Append-only SQLite entries bind individually
verified v12.4 transition checkpoints to their exact prior transition and
two separately trusted Ed25519 witness acknowledgements. Historical replay
requires externally pinned latest head/count and the original, independently
sourced before/after snapshots per transition. Conflicting signed claims can
be inspected, but unseen split views cannot be detected locally.

No trust activation, external anchor updates or publication. GO-13 HOLD/DENY.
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
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_epoch_transition_v124 import (
    FIELDS as TRANSITION_FIELDS, verify_checkpoint as verify_transition,
)

VERSION = "PALACO-BT-CI-EPOCH-TRANSITION-CHECKPOINT-JOURNAL-V1"
RECEIPT_VERSION = "PALACO-BT-CI-EPOCH-TRANSITION-ACK-V1"
FIELDS = {"version", "sequence", "previous_digest", "transition_digest",
          "prior_head", "next_head", "prior_registry", "next_registry",
          "prior_sequence", "next_sequence", "receipts",
          "decision", "authorization"}
RECEIPT_FIELDS = {"version", "sequence", "previous_digest", "transition_digest",
                  "witness_id", "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE transition_checkpoints (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 transition_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);
"""
MAX_ENTRIES = 10000
MAX_EVENT_BYTES = 8192
MAX_RECEIPT_BYTES = 4096
SOURCE_FIELDS = {"checkpoint", "prior_journal", "next_journal", "prior_head",
                 "next_head", "prior_registry", "next_registry",
                 "prior_epochs", "next_epochs", "prior_sources", "next_sources",
                 "nonce", "old_governor", "new_governor", "witnesses"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("transition journal exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("transition journal missing or symlinked")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _receipt_body(sequence: int, previous: str,
                  checkpoint_hash: str, witness: Ed25519PublicKey) -> dict:
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid transition acknowledgement sequence")
    check_hex(previous)
    check_hex(checkpoint_hash)
    return {"version": RECEIPT_VERSION, "sequence": sequence,
            "previous_digest": previous, "transition_digest": checkpoint_hash,
            "witness_id": public_id(witness),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(sequence: int, previous: str, checkpoint_hash: str,
                 witness: Ed25519PrivateKey) -> bytes:
    body = _receipt_body(sequence, previous, checkpoint_hash,
                         witness.public_key())
    raw = serialize({**body, "signature": base64.b64encode(
        witness.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("transition acknowledgement oversize")
    return raw


def _receipts(receipts: list[bytes], number: int, previous: str,
              checkpoint_hash: str,
              witnesses: dict[str, Ed25519PublicKey]) -> list[str]:
    if (type(receipts) is not list or len(receipts) != 2
            or type(witnesses) is not dict or len(witnesses) < 2):
        raise EvidenceRejected("two independently trusted witnesses required")
    identities = []
    for raw in receipts:
        if type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT_BYTES:
            raise EvidenceRejected("invalid signed acknowledgement bytes")
        doc = strictly_parse(raw, RECEIPT_FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical acknowledgement")
        identity = doc["witness_id"]
        if (type(identity) is not str or identity not in witnesses
                or identity in identities
                or public_id(witnesses[identity]) != identity):
            raise EvidenceRejected("duplicate or untrusted checkpoint witness")
        key = witnesses[identity]
        expected = _receipt_body(number, previous, checkpoint_hash, key)
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("acknowledgement signs different transition")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid signature encoding")
            sig = base64.b64decode(doc["signature"], validate=True)
            if len(sig) != 64:
                raise ValueError("signature length")
            key.verify(sig, serialize(expected))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("invalid acknowledgement signature") from exc
        identities.append(identity)
    return sorted(identities)


def _source(source: dict) -> dict:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("independent transition evidence incomplete")
    raw = source["checkpoint"]
    if type(raw) is not bytes:
        raise EvidenceRejected("missing original signed transition")
    checked = verify_transition(
        raw, source["prior_journal"], source["next_journal"],
        source["prior_head"], source["next_head"],
        source["prior_registry"], source["next_registry"],
        source["prior_epochs"], source["next_epochs"],
        source["prior_sources"], source["next_sources"], source["nonce"],
        source["old_governor"], source["new_governor"], digest(raw))
    doc = strictly_parse(raw, TRANSITION_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical original transition")
    if checked["authorization"] != "DENY":
        raise EvidenceRejected("unauthorized transition checkpoint")
    return doc


def _event(number: int, previous: str, checkpoint_hash: str,
           transition: dict, encoded: list[str]) -> dict:
    return {"version": VERSION, "sequence": number,
            "previous_digest": previous, "transition_digest": checkpoint_hash,
            "prior_head": transition["prior_head"],
            "next_head": transition["next_head"],
            "prior_registry": transition["prior_registry"],
            "next_registry": transition["next_registry"],
            "prior_sequence": transition["prior_sequence"],
            "next_sequence": transition["next_sequence"],
            "receipts": encoded, "decision": "HOLD", "authorization": "DENY"}


def replay(con: sqlite3.Connection, independent_head: str,
           independent_count: int, independent_sources: list[dict]) -> dict:
    check_hex(independent_head)
    if (type(independent_count) is not int or not 0 <= independent_count <= MAX_ENTRIES
            or type(independent_sources) is not list
            or len(independent_sources) != independent_count):
        raise EvidenceRejected("independent transition journal count mismatch")
    rows = con.execute(
        "SELECT sequence,transition_digest,event_digest,payload "
        "FROM transition_checkpoints ORDER BY sequence").fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or unexpected transition checkpoint")
    prior = ZERO
    last_next = None
    last_sequence = None
    for number, (seq, transition_hash, event_hash, raw) in enumerate(rows, 1):
        if (type(seq) is not int or seq != number
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                or digest(raw) != event_hash):
            raise EvidenceRejected("tampered, reordered or omitted transition entry")
        source = independent_sources[number - 1]
        transition = _source(source)
        if transition_hash != digest(source["checkpoint"]):
            raise EvidenceRejected("historic transition digest mismatch")
        if (last_next is not None
                and (transition["prior_head"] != last_next
                     or transition["prior_sequence"] != last_sequence)):
            raise EvidenceRejected("conflicting or nonconsecutive transition successor")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw or type(doc["receipts"]) is not list:
            raise EvidenceRejected("noncanonical transition checkpoint journal event")
        receipt_bytes = []
        for encoded in doc["receipts"]:
            if type(encoded) is not str:
                raise EvidenceRejected("non-text acknowledgement")
            try:
                receipt_bytes.append(base64.b64decode(encoded, validate=True))
            except (TypeError, ValueError, binascii.Error) as exc:
                raise EvidenceRejected("invalid receipt base64") from exc
        _receipts(receipt_bytes, number, prior, transition_hash,
                  source["witnesses"])
        if ([base64.b64encode(r).decode("ascii") for r in receipt_bytes] != doc["receipts"]
                or doc != _event(number, prior, transition_hash,
                                 transition, doc["receipts"])):
            raise EvidenceRejected("transition journal diverges from original receipts")
        prior, last_next, last_sequence = (
            event_hash, transition["next_head"], transition["next_sequence"])
    if prior != independent_head:
        raise EvidenceRejected("independently pinned transition journal rollback")
    return {"entries": len(rows), "latest_digest": prior,
            "last_next_head": last_next, "last_next_sequence": last_sequence,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independent_head: str, independent_count: int,
            independent_sources: list[dict]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independent_head, independent_count,
                        independent_sources)
        con.execute("COMMIT")
        return result


def append(path: Path, independent_prior_head: str,
           independent_prior_sources: list[dict],
           new_source: dict, receipts: list[bytes]) -> dict:
    check_hex(independent_prior_head)
    transition = _source(new_source)
    transition_hash = digest(new_source["checkpoint"])
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independent_prior_head,
                           len(independent_prior_sources), independent_prior_sources)
            seq = prior["entries"] + 1
            if seq > MAX_ENTRIES:
                raise EvidenceRejected("transition journal capacity exhausted")
            if (prior["last_next_head"] is not None
                    and (transition["prior_head"] != prior["last_next_head"]
                         or transition["prior_sequence"] != prior["last_next_sequence"])):
                raise EvidenceRejected("competing transition successor")
            _receipts(receipts, seq, independent_prior_head,
                      transition_hash, new_source["witnesses"])
            encoded = [base64.b64encode(r).decode("ascii") for r in receipts]
            raw = serialize(_event(seq, independent_prior_head,
                                   transition_hash, transition, encoded))
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("transition journal event oversized")
            new_head = digest(raw)
            con.execute("INSERT INTO transition_checkpoints VALUES (?,?,?,?)",
                        (seq, transition_hash, new_head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting transition checkpoint") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"entries": seq, "latest_digest": new_head,
            "status": "LOCAL_REFERENCE_REQUIRES_INDEPENDENT_ANCHOR",
            "decision": "HOLD", "authorization": "DENY"}


def inspect_split_view(first_raw: bytes, second_raw: bytes,
                       first_source: dict, second_source: dict) -> dict:
    """Compare two independently VERIFIED signed claims, never assert completeness."""
    first = _source(first_source)
    second = _source(second_source)
    if (type(first_raw) is not bytes or first_raw != first_source["checkpoint"]
            or type(second_raw) is not bytes or second_raw != second_source["checkpoint"]):
        raise EvidenceRejected("unsigned or source-mismatched split-view claim")
    if (first["prior_head"] != second["prior_head"]
            or first["prior_registry"] != second["prior_registry"]
            or first["prior_sequence"] != second["prior_sequence"]):
        raise EvidenceRejected("claims do not reference the same predecessor")
    return {"classification": (
                "CONFLICTING_SIGNED_SUCCESSORS" if digest(first_raw) != digest(second_raw)
                else "IDENTICAL_SIGNED_CLAIM"),
            "decision": "HOLD", "authorization": "DENY"}
