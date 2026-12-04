"""PALACO Bluetooth v12.1: independently witnessed recovery checkpoint succession.

A local append-only SQLite reference journal links exact v12.0 checkpoint
digests, source attempt counts and two independently trusted Ed25519 witness
receipts. Every historical v12.0 checkpoint is re-verified against its own
independently retained read-only v11.9 journal snapshot and signed proof list.

A separate externally pinned succession head AND expected count are required.
No remote custody, external checkpoint pin advancement, trust activation,
merge, or production authority. GO-13 HOLD/DENY.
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
from witness_publication_archive_receipt_anchor_checkpoint_v120 import (
    FIELDS as CHECKPOINT_FIELDS, verify_checkpoint,
)

VERSION = "PALACO-BT-CI-RECOVERY-CHECKPOINT-SUCCESSION-V1"
RECEIPT_VERSION = "PALACO-BT-CI-RECOVERY-CHECKPOINT-WITNESS-V1"
FIELDS = {"version", "sequence", "previous_digest", "checkpoint_digest",
          "previous_checkpoint_digest", "attempts", "witness_receipts",
          "decision", "authorization"}
RECEIPT_FIELDS = {"version", "sequence", "previous_digest",
                  "checkpoint_digest", "witness_id", "decision",
                  "authorization", "signature"}
SCHEMA = """
CREATE TABLE checkpoint_succession (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 checkpoint_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);
"""
MAX_ENTRIES = 10000
MAX_EVENT_BYTES = 8192
MAX_RECEIPT_BYTES = 8192


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("succession journal exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("succession journal missing or symlinked")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _receipt_body(sequence: int, predecessor: str, checkpoint_hash: str,
                  key: Ed25519PublicKey) -> dict:
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid succession sequence")
    check_hex(predecessor)
    check_hex(checkpoint_hash)
    return {"version": RECEIPT_VERSION, "sequence": sequence,
            "previous_digest": predecessor,
            "checkpoint_digest": checkpoint_hash,
            "witness_id": public_id(key),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(sequence: int, previous_event_digest: str,
                 checkpoint_digest: str,
                 signer: Ed25519PrivateKey) -> bytes:
    body = _receipt_body(sequence, previous_event_digest,
                         checkpoint_digest, signer.public_key())
    raw = serialize({**body, "signature": base64.b64encode(
        signer.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("signed witness receipt too large")
    return raw


def _verify_receipts(receipts: list[bytes], sequence: int,
                     previous: str, checkpoint_hash: str,
                     independent_witnesses: dict[str, Ed25519PublicKey]) -> list[str]:
    if (type(receipts) is not list or len(receipts) != 2
            or type(independent_witnesses) is not dict
            or len(independent_witnesses) < 2):
        raise EvidenceRejected("two independent signed witness receipts required")
    identities = []
    for raw in receipts:
        if type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT_BYTES:
            raise EvidenceRejected("invalid historical witness receipt")
        doc = strictly_parse(raw, RECEIPT_FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical historical witness receipt")
        identity = doc["witness_id"]
        if (type(identity) is not str or identity not in independent_witnesses
                or identity in identities):
            raise EvidenceRejected("repeated or unauthorized witness")
        key = independent_witnesses[identity]
        expected = _receipt_body(sequence, previous, checkpoint_hash, key)
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("witness receipt binds different succession")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("signature must be text")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("signature length")
            key.verify(signature, serialize(expected))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("historical succession signature rejected") from exc
        identities.append(identity)
    return sorted(identities)


def _source(source: dict, expected_previous_checkpoint: str,
            expected_checkpoint: str) -> dict:
    fields = {"checkpoint", "journal", "journal_head", "attempts",
              "initial_anchor", "witness", "witness_receipts", "witnesses"}
    if type(source) is not dict or set(source) != fields:
        raise EvidenceRejected("independent historical checkpoint source missing")
    raw = source["checkpoint"]
    if type(raw) is not bytes or digest(raw) != expected_checkpoint:
        raise EvidenceRejected("source checkpoint differs from pinned digest")
    doc = strictly_parse(raw, CHECKPOINT_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical checkpoint")
    if doc["previous_checkpoint_digest"] != expected_previous_checkpoint:
        raise EvidenceRejected("checkpoint fork or missing predecessor")
    verified = verify_checkpoint(
        raw, source["journal"], source["journal_head"], source["attempts"],
        source["initial_anchor"], expected_previous_checkpoint,
        expected_checkpoint, source["witness"])
    if verified["attempts"] != doc["sequence"]:
        raise EvidenceRejected("checkpoint attempt count inconsistent")
    return verified


def _event(number: int, previous: str, checkpoint_hash: str,
           previous_checkpoint: str, attempts: int, receipt_hex: list[str]) -> dict:
    if type(attempts) is not int or not 0 <= attempts <= MAX_ENTRIES:
        raise EvidenceRejected("invalid historical attempt count")
    return {"version": VERSION, "sequence": number,
            "previous_digest": previous,
            "checkpoint_digest": checkpoint_hash,
            "previous_checkpoint_digest": previous_checkpoint,
            "attempts": attempts, "witness_receipts": receipt_hex,
            "decision": "HOLD", "authorization": "DENY"}


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           independently_pinned_count: int,
           independent_sources: list[dict]) -> dict:
    check_hex(independently_pinned_head)
    if (type(independently_pinned_count) is not int
            or not 0 <= independently_pinned_count <= MAX_ENTRIES
            or type(independent_sources) is not list
            or len(independent_sources) != independently_pinned_count):
        raise EvidenceRejected("independent high-water count inconsistent")
    rows = con.execute(
        "SELECT sequence,checkpoint_digest,event_digest,payload "
        "FROM checkpoint_succession ORDER BY sequence").fetchall()
    if len(rows) != independently_pinned_count:
        raise EvidenceRejected("checkpoint succession missing or truncated")
    previous_event = ZERO
    previous_checkpoint = ZERO
    previous_attempts = -1
    first_initial_anchor = None
    for sequence, (number, checkpoint_hash, event_hash, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != sequence
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                or digest(raw) != event_hash):
            raise EvidenceRejected("altered or missing succession event")
        check_hex(checkpoint_hash)
        source = independent_sources[sequence - 1]
        _source(source, previous_checkpoint, checkpoint_hash)
        # Each successor is a cumulative checkpoint of the same original
        # independently pinned anchor history, not an unrelated new root.
        initial = source["initial_anchor"]
        if first_initial_anchor is None:
            first_initial_anchor = initial
        elif initial != first_initial_anchor:
            raise EvidenceRejected("successor changed original independent anchor context")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical succession event")
        encoded = doc["witness_receipts"]
        if type(encoded) is not list or len(encoded) != 2:
            raise EvidenceRejected("missing signed witness evidence")
        receipts = []
        for value in encoded:
            if type(value) is not str:
                raise EvidenceRejected("invalid witness encoding")
            try:
                receipts.append(base64.b64decode(value, validate=True))
            except (ValueError, TypeError, binascii.Error) as exc:
                raise EvidenceRejected("invalid witness base64") from exc
        identities = _verify_receipts(
            receipts, sequence, previous_event, checkpoint_hash, source["witnesses"])
        if [base64.b64encode(r).decode("ascii") for r in receipts] != encoded:
            raise EvidenceRejected("noncanonical witness receipt encoding")
        attempts = strictly_parse(source["checkpoint"], CHECKPOINT_FIELDS)["sequence"]
        if (attempts <= previous_attempts
                or doc != _event(sequence, previous_event,
                                  checkpoint_hash, previous_checkpoint,
                                  attempts, encoded)
                or doc["checkpoint_digest"] != checkpoint_hash):
            raise EvidenceRejected("conflicting or non-advancing checkpoint successor")
        previous_event = event_hash
        previous_checkpoint = checkpoint_hash
        previous_attempts = attempts
    if previous_event != independently_pinned_head:
        raise EvidenceRejected("independent checkpoint succession rollback")
    return {"entries": len(rows), "latest_digest": previous_event,
            "latest_checkpoint": previous_checkpoint, "latest_attempts": previous_attempts,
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


def append(path: Path, independently_pinned_previous_head: str,
           independent_prior_sources: list[dict], new_source: dict,
           receipts: list[bytes]) -> dict:
    check_hex(independently_pinned_previous_head)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_previous_head,
                           len(independent_prior_sources), independent_prior_sources)
            number = prior["entries"] + 1
            if number > MAX_ENTRIES:
                raise EvidenceRejected("checkpoint succession capacity exceeded")
            raw_checkpoint = new_source.get("checkpoint") if type(new_source) is dict else None
            if type(raw_checkpoint) is not bytes:
                raise EvidenceRejected("missing new signed checkpoint")
            checkpoint_hash = digest(raw_checkpoint)
            _source(new_source, prior["latest_checkpoint"], checkpoint_hash)
            attempts = strictly_parse(raw_checkpoint, CHECKPOINT_FIELDS)["sequence"]
            if attempts <= prior["latest_attempts"]:
                raise EvidenceRejected("non-advancing or repeated checkpoint")
            _verify_receipts(receipts, number, prior["latest_digest"],
                             checkpoint_hash, new_source["witnesses"])
            encoded = [base64.b64encode(r).decode("ascii") for r in receipts]
            event = _event(number, prior["latest_digest"], checkpoint_hash,
                           prior["latest_checkpoint"], attempts, encoded)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("oversized checkpoint succession event")
            event_hash = digest(raw)
            con.execute("INSERT INTO checkpoint_succession VALUES (?,?,?,?)",
                        (number, checkpoint_hash, event_hash, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting checkpoint fork") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"entries": number, "latest_digest": event_hash,
            "latest_checkpoint": checkpoint_hash,
            "status": "LOCAL_REFERENCE_REQUIRES_INDEPENDENT_ANCHOR",
            "decision": "HOLD", "authorization": "DENY"}
