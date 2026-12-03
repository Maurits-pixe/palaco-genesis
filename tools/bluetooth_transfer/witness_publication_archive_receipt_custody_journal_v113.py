"""PALACO Bluetooth v11.3: chained, challenge-bound custody inspection journal.

One inspection cycle contains two independently signed v11.2 custody receipts,
the current v11.1 manifest fingerprint, exact cycle ordinal and predecessor
event hash. Replay requires a separately retained latest event hash, an
independently trusted custodian roster and the complete unmodified archive.
Cycle order is logical, NOT a proof of wall-clock time or scheduled attendance.
Reference-only; GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_custody_v112 import (
    FIELDS as RECEIPT_FIELDS, MAX_RECEIPT_BYTES, inventory,
    verify as verify_custody,
)

VERSION = "PALACO-BT-CI-INSPECTION-CYCLE-JOURNAL-V1"
FIELDS = {"version", "cycle", "previous_digest", "challenge",
          "root_sha256", "history_head", "receipts_b64", "decision",
          "authorization"}
SCHEMA = """
CREATE TABLE custody_inspection_cycles (
 cycle INTEGER PRIMARY KEY CHECK(cycle > 0),
 challenge TEXT NOT NULL UNIQUE,
 root_sha256 TEXT NOT NULL,
 previous_digest TEXT NOT NULL,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);
"""
MAX_CYCLES = 10000
MAX_EVENT_BYTES = 275000


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("custody inspection journal already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("custody inspection journal unavailable or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _decode_receipts(encoded: object) -> list[bytes]:
    if type(encoded) is not list or len(encoded) != 2:
        raise EvidenceRejected("two custody receipts required for inspection cycle")
    receipts = []
    for item in encoded:
        if type(item) is not str:
            raise EvidenceRejected("custody receipt encoding must be text")
        try:
            raw = base64.b64decode(item, validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid custody receipt encoding") from exc
        if not raw or len(raw) > MAX_RECEIPT_BYTES:
            raise EvidenceRejected("custody receipt outside size bound")
        if serialize(strictly_parse(raw, RECEIPT_FIELDS)) != raw:
            raise EvidenceRejected("noncanonical historical custody receipt")
        receipts.append(raw)
    return receipts


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           archive: Path, independently_pinned_archive_head: str,
           exporter: Ed25519PublicKey,
           recipients: dict[str, Ed25519PublicKey],
           custodians: dict[str, Ed25519PublicKey],
           expected_cycles: int | None = None) -> dict:
    check_hex(independently_pinned_head)
    check_hex(independently_pinned_archive_head)
    if expected_cycles is not None and (
            type(expected_cycles) is not int or not 0 <= expected_cycles <= MAX_CYCLES):
        raise EvidenceRejected("external cycle count invalid")
    rows = con.execute(
        "SELECT cycle,challenge,root_sha256,previous_digest,event_digest,payload "
        "FROM custody_inspection_cycles ORDER BY cycle").fetchall()
    if len(rows) > MAX_CYCLES:
        raise EvidenceRejected("inspection cycle capacity exceeded")
    if expected_cycles is not None and len(rows) != expected_cycles:
        raise EvidenceRejected("independently expected inspection cycle missing")
    root, _ = inventory(archive)
    prior = ZERO
    used_challenges = set()
    for expected, (cycle, challenge, stored_root, previous, event_digest, raw) in enumerate(rows, 1):
        if (type(cycle) is not int or cycle != expected
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                or previous != prior or digest(raw) != event_digest
                or stored_root != root):
            raise EvidenceRejected("missing, reordered, altered or foreign inspection")
        event = strictly_parse(raw, FIELDS)
        if (serialize(event) != raw or event["version"] != VERSION
                or type(event["cycle"]) is not int or event["cycle"] != expected
                or event["previous_digest"] != previous
                or event["challenge"] != challenge
                or event["root_sha256"] != root
                or event["history_head"] != independently_pinned_archive_head
                or event["decision"] != "HOLD"
                or event["authorization"] != "DENY"):
            raise EvidenceRejected("inspection event not canonically bound")
        check_hex(challenge)
        check_hex(previous)
        check_hex(event_digest)
        if challenge in used_challenges:
            raise EvidenceRejected("inspection challenge replay")
        receipts = _decode_receipts(event["receipts_b64"])
        verify_custody(archive, receipts, challenge, independently_pinned_archive_head,
                       exporter, recipients, custodians)
        used_challenges.add(challenge)
        prior = event_digest
    if prior != independently_pinned_head:
        raise EvidenceRejected("independently pinned inspection history mismatch")
    return {"cycles": len(rows), "latest_digest": prior,
            "root_sha256": root, "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            archive: Path, independently_pinned_archive_head: str,
            exporter: Ed25519PublicKey,
            recipients: dict[str, Ed25519PublicKey],
            custodians: dict[str, Ed25519PublicKey],
            expected_cycles: int | None = None) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, archive,
                        independently_pinned_archive_head, exporter, recipients,
                        custodians, expected_cycles)
        con.execute("COMMIT")
        return result


def append(path: Path, archive: Path, challenge: str, cycle: int,
           independently_pinned_prior: str, independently_pinned_archive_head: str,
           receipts: list[bytes], exporter: Ed25519PublicKey,
           recipients: dict[str, Ed25519PublicKey],
           custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(challenge)
    check_hex(independently_pinned_prior)
    check_hex(independently_pinned_archive_head)
    if type(cycle) is not int or not 1 <= cycle <= MAX_CYCLES:
        raise EvidenceRejected("inspection cycle outside bound")
    # Verify a fresh challenge-bound two-custodian inspection before storing it.
    _decode_receipts([base64.b64encode(raw).decode("ascii")
                      for raw in receipts] if type(receipts) is list
                      and all(type(raw) is bytes for raw in receipts) else [])
    verify_custody(archive, receipts, challenge, independently_pinned_archive_head,
                   exporter, recipients, custodians)
    root, _ = inventory(archive)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_prior, archive,
                           independently_pinned_archive_head, exporter,
                           recipients, custodians, expected_cycles=cycle - 1)
            if prior["cycles"] >= MAX_CYCLES:
                raise EvidenceRejected("inspection cycle journal capacity reached")
            event = {"version": VERSION, "cycle": cycle,
                     "previous_digest": independently_pinned_prior,
                     "challenge": challenge, "root_sha256": root,
                     "history_head": independently_pinned_archive_head,
                     "receipts_b64": [base64.b64encode(raw).decode("ascii") for raw in receipts],
                     "decision": "HOLD", "authorization": "DENY"}
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("inspection event exceeds bound")
            head = digest(raw)
            con.execute(
                "INSERT INTO custody_inspection_cycles VALUES (?,?,?,?,?,?)",
                (cycle, challenge, root, prior["latest_digest"], head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting inspection cycle") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"cycles": cycle, "latest_digest": head,
            "decision": "HOLD", "authorization": "DENY"}
