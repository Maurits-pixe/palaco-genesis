"""PALACO Bluetooth v12.8 — deny-only conflict archive checkpoint succession.

A local append-only SQLite reference ledger requires every v12.7 signed
checkpoint to be independently verified against its *own immutable historical*
v12.6 conflict-journal snapshot and original external pins. Every entry
requires two separate Ed25519 custody signatures. The source high-water count
must increase and each checkpoint must bind the prior signed checkpoint.

This is NOT external physical custody, remote consensus, a trust-root
activation, or an externally atomic commit. GO-13 HOLD/DENY. No deployment.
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
from witness_publication_archive_receipt_conflict_archive_v127 import (
    FIELDS as CHECKPOINT_FIELDS, verify_checkpoint,
)

VERSION = "PALACO-BT-CI-CONFLICT-ARCHIVE-SUCCESSION-V1"
RECEIPT_VERSION = "PALACO-BT-CI-CONFLICT-ARCHIVE-SUCCESSION-RECEIPT-V1"
FIELDS = {"version", "sequence", "previous_digest", "checkpoint_digest",
          "previous_checkpoint_digest", "conflict_count", "conflict_head",
          "receipts", "decision", "authorization"}
RECEIPT_FIELDS = {"version", "sequence", "previous_digest", "checkpoint_digest",
                  "custodian_id", "decision", "authorization", "signature"}
SOURCE_FIELDS = {"checkpoint", "journal", "journal_head", "conflict_count",
                 "conflicts", "previous_checkpoint", "nonce",
                 "checkpoint_custodians", "receipt_custodians"}
SCHEMA = """CREATE TABLE conflict_archive_succession (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 checkpoint_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""
MAX_ENTRIES = 10000
MAX_EVENT = 8192
MAX_RECEIPT = 4096


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("archive succession journal already exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("archive succession journal missing or symlinked")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _source(source: dict, expected_previous: str) -> dict:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("independent archive checkpoint source incomplete")
    if source["previous_checkpoint"] != expected_previous:
        raise EvidenceRejected("independent archive predecessor pin mismatch")
    raw = source["checkpoint"]
    if type(raw) is not bytes:
        raise EvidenceRejected("missing original signed conflict archive checkpoint")
    checkpoint_hash = digest(raw)
    verified = verify_checkpoint(
        raw, source["journal"], source["journal_head"], source["conflict_count"],
        source["conflicts"], expected_previous, checkpoint_hash, source["nonce"],
        source["checkpoint_custodians"])
    doc = strictly_parse(raw, CHECKPOINT_FIELDS)
    if serialize(doc) != raw or verified["authorization"] != "DENY":
        raise EvidenceRejected("noncanonical or unauthorized source checkpoint")
    if doc["previous_checkpoint_digest"] != expected_previous:
        raise EvidenceRejected("historical conflict archive checkpoint fork")
    return {"checkpoint_digest": checkpoint_hash,
            "conflict_count": verified["sequence"],
            "conflict_head": verified["journal_head"]}


def _receipt_body(sequence: int, predecessor: str, checkpoint_hash: str,
                  custodian: Ed25519PublicKey) -> dict:
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid archive succession sequence")
    check_hex(predecessor)
    check_hex(checkpoint_hash)
    return {"version": RECEIPT_VERSION, "sequence": sequence,
            "previous_digest": predecessor, "checkpoint_digest": checkpoint_hash,
            "custodian_id": public_id(custodian),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(sequence: int, predecessor: str, checkpoint_hash: str,
                 custodian: Ed25519PrivateKey) -> bytes:
    body = _receipt_body(sequence, predecessor, checkpoint_hash,
                         custodian.public_key())
    raw = serialize({**body, "signature": base64.b64encode(
        custodian.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_RECEIPT:
        raise EvidenceRejected("custodian archive succession receipt too large")
    return raw


def _verify_receipts(receipts: list[bytes], sequence: int, predecessor: str,
                     checkpoint_hash: str,
                     roster: dict[str, Ed25519PublicKey]) -> None:
    if type(receipts) is not list or len(receipts) != 2 or type(roster) is not dict or len(roster) < 2:
        raise EvidenceRejected("two independent archive succession custodians required")
    identities = set()
    for raw in receipts:
        if type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT:
            raise EvidenceRejected("invalid signed archive custody receipt")
        doc = strictly_parse(raw, RECEIPT_FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical archive custody receipt")
        identity = doc["custodian_id"]
        if (type(identity) is not str or identity not in roster or identity in identities
                or public_id(roster[identity]) != identity):
            raise EvidenceRejected("duplicate or untrusted archive custodian")
        expected = _receipt_body(sequence, predecessor, checkpoint_hash, roster[identity])
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("custodian receipt signs different predecessor")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid signature encoding")
            sig = base64.b64decode(doc["signature"], validate=True)
            if len(sig) != 64:
                raise ValueError("invalid Ed25519 signature length")
            roster[identity].verify(sig, serialize(expected))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("archive custodian signature rejected") from exc
        identities.add(identity)


def _event(sequence: int, prior: str, previous_checkpoint: str,
           verified: dict, receipts: list[bytes]) -> dict:
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": prior,
            "checkpoint_digest": verified["checkpoint_digest"],
            "previous_checkpoint_digest": previous_checkpoint,
            "conflict_count": verified["conflict_count"],
            "conflict_head": verified["conflict_head"],
            "receipts": [base64.b64encode(raw).decode("ascii") for raw in receipts],
            "decision": "HOLD", "authorization": "DENY"}


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           independently_pinned_count: int,
           independent_sources: list[dict]) -> dict:
    check_hex(independently_pinned_head)
    if (type(independently_pinned_count) is not int
            or not 0 <= independently_pinned_count <= MAX_ENTRIES
            or type(independent_sources) is not list
            or len(independent_sources) != independently_pinned_count):
        raise EvidenceRejected("independent archive succession high-water count mismatch")
    rows = con.execute(
        "SELECT sequence,checkpoint_digest,event_digest,payload "
        "FROM conflict_archive_succession ORDER BY sequence").fetchall()
    if len(rows) != independently_pinned_count:
        raise EvidenceRejected("truncated or unexpected archive succession history")
    prior = ZERO
    previous_checkpoint = ZERO
    last_count = 0
    for sequence, (number, checkpoint_hash, event_hash, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != sequence or type(raw) is not bytes
                or not raw or len(raw) > MAX_EVENT or digest(raw) != event_hash):
            raise EvidenceRejected("archive succession row modified or skipped")
        source = independent_sources[sequence - 1]
        verified = _source(source, previous_checkpoint)
        if (checkpoint_hash != verified["checkpoint_digest"]
                or verified["conflict_count"] <= last_count):
            raise EvidenceRejected("conflicting or non-advancing archive checkpoint")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw or type(doc["receipts"]) is not list or len(doc["receipts"]) != 2:
            raise EvidenceRejected("noncanonical historical archive succession event")
        receipts = []
        for encoded in doc["receipts"]:
            if type(encoded) is not str:
                raise EvidenceRejected("non-text archive custodian receipt")
            try:
                receipts.append(base64.b64decode(encoded, validate=True))
            except (TypeError, ValueError, binascii.Error) as exc:
                raise EvidenceRejected("invalid archive receipt base64") from exc
        _verify_receipts(receipts, sequence, prior, checkpoint_hash,
                         source["receipt_custodians"])
        if doc != _event(sequence, prior, previous_checkpoint, verified, receipts):
            raise EvidenceRejected("historical archive succession differs from original evidence")
        previous_checkpoint, last_count, prior = (
            checkpoint_hash, verified["conflict_count"], event_hash)
    if prior != independently_pinned_head:
        raise EvidenceRejected("externally pinned archive succession rollback")
    return {"entries": len(rows), "latest_digest": prior,
            "latest_checkpoint": previous_checkpoint,
            "latest_conflict_count": last_count,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            independently_pinned_count: int,
            independent_sources: list[dict]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head,
                        independently_pinned_count, independent_sources)
        con.execute("COMMIT")
        return result


def append(path: Path, independently_pinned_prior_head: str,
           independent_prior_sources: list[dict],
           new_source: dict, receipts: list[bytes]) -> dict:
    check_hex(independently_pinned_prior_head)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_prior_head,
                           len(independent_prior_sources), independent_prior_sources)
            sequence = prior["entries"] + 1
            if sequence > MAX_ENTRIES:
                raise EvidenceRejected("archive succession capacity exhausted")
            verified = _source(new_source, prior["latest_checkpoint"])
            if verified["conflict_count"] <= prior["latest_conflict_count"]:
                raise EvidenceRejected("non-advancing or duplicate conflict archive")
            _verify_receipts(receipts, sequence, prior["latest_digest"],
                             verified["checkpoint_digest"],
                             new_source["receipt_custodians"])
            event = _event(sequence, prior["latest_digest"],
                           prior["latest_checkpoint"], verified, receipts)
            raw = serialize(event)
            if len(raw) > MAX_EVENT:
                raise EvidenceRejected("archive succession record exceeds size limit")
            next_head = digest(raw)
            con.execute("INSERT INTO conflict_archive_succession VALUES (?,?,?,?)",
                        (sequence, verified["checkpoint_digest"], next_head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or racing archive succession") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"entries": sequence, "latest_digest": next_head,
            "latest_checkpoint": verified["checkpoint_digest"],
            "status": "LOCAL_ARCHIVE_SUCCESSION_REQUIRES_INDEPENDENT_ANCHOR",
            "decision": "HOLD", "authorization": "DENY"}
