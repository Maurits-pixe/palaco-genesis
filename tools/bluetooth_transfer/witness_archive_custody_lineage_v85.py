"""PALACO Bluetooth v8.5: hash-linked archive custody receipt lineage.

The source v8.4 register is inspected against its ORIGINAL full archive and
the caller's separately pinned signer rosters before a local, CAS-protected
history append. Every read replays each 2-of-3 receipt quorum including ALL
provided signers, rejecting a third contradictory signature, duplicate
custody identities, missing history and externally pinned head divergence.

A hash chain plus an externally retained head is NOT remote immutable storage,
proof of independent operators, a cross-system atomic commit or BLE transport.
All states remain HOLD/DENY; GO-13 remains HOLD.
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
from witness_handoff_lineage_v79 import ZERO, digest
from witness_archive_custody_v84 import (
    connect as connect_custody, inspect_record, verify_quorum,
)

VERSION = "PALACO-BT-CI-ARCHIVE-CUSTODY-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "lineage_digest", "manifest_sha256", "inventory_sha256",
          "archive_count", "receipts", "decision", "authorization"}
SCHEMA = """
CREATE TABLE archive_custody_lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 previous_digest TEXT NOT NULL,
 nonce TEXT NOT NULL UNIQUE,
 lineage_digest TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""
MAX_EVENTS = 10000


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("archive custody lineage missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("archive custody lineage already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def decode_receipts(value: object) -> list[bytes]:
    if type(value) is not list or not 2 <= len(value) <= 3:
        raise EvidenceRejected("invalid historical receipt set")
    result = []
    for encoded in value:
        if type(encoded) is not str:
            raise EvidenceRejected("invalid historical receipt encoding")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid historical receipt base64") from exc
        if not raw or len(raw) > 8192:
            raise EvidenceRejected("historical receipt exceeds limit")
        result.append(raw)
    return result


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           independently_pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if (type(independently_pinned_custodians) is not dict
            or len(independently_pinned_custodians) != 3
            or any(public_id(key) != identity
                   for identity, key in independently_pinned_custodians.items())):
        raise EvidenceRejected("external three-key custody roster invalid")
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,lineage_digest,manifest_sha256,"
        "payload,event_digest FROM archive_custody_lineage ORDER BY sequence"
    ).fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("archive custody history exceeds limit")
    previous = ZERO
    seen_nonce: set[str] = set()
    seen_archive: set[str] = set()
    seen_manifest: set[str] = set()
    for expected, (seq, predecessor, nonce, lineage_hash, manifest_hash,
                   raw, event_hash) in enumerate(rows, 1):
        if (type(seq) is not int or seq != expected or predecessor != previous
                or type(raw) is not bytes or digest(raw) != event_hash):
            raise EvidenceRejected("archive custody history broken or reordered")
        document = strictly_parse(raw, FIELDS)
        if serialize(document) != raw:
            raise EvidenceRejected("noncanonical archive custody history")
        if (document["version"] != VERSION or type(document["sequence"]) is not int
                or document["sequence"] != expected
                or document["previous_digest"] != predecessor
                or document["nonce"] != nonce
                or document["lineage_digest"] != lineage_hash
                or document["manifest_sha256"] != manifest_hash
                or document["decision"] != "HOLD"
                or document["authorization"] != "DENY"):
            raise EvidenceRejected("archive custody history metadata altered")
        for key in ("nonce", "lineage_digest", "manifest_sha256",
                    "inventory_sha256"):
            check_hex(document[key])
        check_hex(event_hash)
        if nonce in seen_nonce or lineage_hash in seen_archive or manifest_hash in seen_manifest:
            raise EvidenceRejected("replayed or conflicting archive custody lineage")
        count = document["archive_count"]
        if type(count) is not int or not 0 <= count <= 8:
            raise EvidenceRejected("archive historical receipt count invalid")
        proof = {name: document[name] for name in
                 ("lineage_digest", "manifest_sha256",
                  "inventory_sha256", "archive_count")}
        verify_quorum(nonce, proof, decode_receipts(document["receipts"]),
                      independently_pinned_custodians)
        seen_nonce.add(nonce)
        seen_archive.add(lineage_hash)
        seen_manifest.add(manifest_hash)
        previous = event_hash
    if previous != independently_pinned_head:
        raise EvidenceRejected("external custody lineage anchor differs (rollback/fork)")
    return {"sequence": len(rows), "latest_digest": previous,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            independently_pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head,
                        independently_pinned_custodians)
        con.execute("COMMIT")
        return result


def append(path: Path, custody_register: Path, archive: Path,
           nonce: str, independently_pinned_archive_head: str,
           independently_pinned_expected_history_head: str,
           archive_signer: Ed25519PublicKey,
           exporters: dict[str, Ed25519PublicKey],
           senders: dict[str, Ed25519PublicKey],
           handoff_receivers: dict[str, Ed25519PublicKey],
           receipt_recipients: dict[str, Ed25519PublicKey],
           independently_pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(independently_pinned_archive_head)
    # Full independent verification of the complete archive, full file
    # inventory and signed v8.4 quorum precedes every local append.
    verified = inspect_record(
        custody_register, archive, independently_pinned_archive_head,
        archive_signer, exporters, senders, handoff_receivers,
        receipt_recipients, nonce, independently_pinned_custodians)
    with closing(connect_custody(custody_register)) as source:
        source.execute("BEGIN")
        row = source.execute(
            "SELECT receipts FROM custody WHERE nonce=? AND lineage_digest=?",
            (nonce, independently_pinned_archive_head)).fetchone()
        if row is None or type(row[0]) is not bytes:
            raise EvidenceRejected("verified source custody receipts unavailable")
        original = strictly_parse(row[0], {"receipts"})
        if serialize(original) != row[0]:
            raise EvidenceRejected("noncanonical archived custody set")
        receipts = decode_receipts(original["receipts"])
        source.execute("COMMIT")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_expected_history_head,
                           independently_pinned_custodians)
            if prior["sequence"] >= MAX_EVENTS:
                raise EvidenceRejected("archive custody lineage at capacity")
            payload = {"version": VERSION, "sequence": prior["sequence"] + 1,
                       "previous_digest": prior["latest_digest"],
                       "nonce": nonce,
                       "lineage_digest": verified["lineage_digest"],
                       "manifest_sha256": verified["manifest_sha256"],
                       "inventory_sha256": verified["inventory_sha256"],
                       "archive_count": verified["archive_count"],
                       "receipts": [base64.b64encode(raw).decode("ascii")
                                    for raw in receipts],
                       "decision": "HOLD", "authorization": "DENY"}
            verify_quorum(nonce, {key: payload[key] for key in (
                "lineage_digest", "manifest_sha256",
                "inventory_sha256", "archive_count")}, receipts,
                independently_pinned_custodians)
            raw = serialize(payload)
            if len(raw) > 8192:
                raise EvidenceRejected("archive custody lineage record too large")
            new_hash = digest(raw)
            con.execute(
                "INSERT INTO archive_custody_lineage VALUES (?,?,?,?,?,?,?)",
                (payload["sequence"], prior["latest_digest"], nonce,
                 verified["lineage_digest"], verified["manifest_sha256"],
                 raw, new_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting archive custody") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    # It is the caller's responsibility to publish this digest to a genuinely
    # independent append-only high-water source BEFORE treating it as pinned.
    return {"sequence": payload["sequence"], "latest_digest": new_hash,
            "decision": "HOLD", "authorization": "DENY"}
