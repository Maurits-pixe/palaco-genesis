"""PALACO Bluetooth v7.6: local append-only custody receipt history (HOLD/DENY).

Records verified pending-publication evidence from the v7.5 receiver into
one SQLite transaction and rechecks *all* custody signatures on every read.
A caller MUST pin the latest journal digest independently; the journal does
not publish a remote anchor, prove independent custody, or grant authority.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_custody_store_v75 import collect, inspect as inspect_pending
from witness_recovery_v74 import FIELDS as RECEIPT_FIELDS, verify_receipts

VERSION = "PALACO-BT-CI-CUSTODY-JOURNAL-V1"
ZERO = "0" * 64
FIELDS = {"version", "ordinal", "previous_journal_digest", "generation",
          "previous_digest", "successor_digest", "sequence", "head",
          "root_id", "receipts", "decision", "authorization"}
SCHEMA = """
CREATE TABLE entries (
 ordinal INTEGER PRIMARY KEY CHECK(ordinal>0),
 predecessor TEXT NOT NULL,
 payload BLOB NOT NULL,
 digest TEXT NOT NULL UNIQUE
);
"""


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("custody journal missing or unsafe")
    con = sqlite3.connect(path, timeout=5, isolation_level=None)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("custody journal target already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    previous_journal = ZERO
    previous_successor = None
    previous_generation = 0
    rows = con.execute("SELECT ordinal,predecessor,payload,digest FROM entries ORDER BY ordinal").fetchall()
    if len(rows) > 10000:
        raise EvidenceRejected("custody history capacity exceeded")
    for number, (ordinal, predecessor, raw, recorded_digest) in enumerate(rows, 1):
        if ordinal != number or predecessor != previous_journal or type(raw) is not bytes:
            raise EvidenceRejected("missing or reordered custody history")
        if recorded_digest != sha(raw):
            raise EvidenceRejected("custody history digest changed")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical custody history")
        if (doc["version"] != VERSION or doc["ordinal"] != number
                or doc["previous_journal_digest"] != previous_journal
                or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
            raise EvidenceRejected("custody history policy mismatch")
        generation = doc["generation"]
        if type(generation) is not int or generation < 1 or (
                previous_generation and generation != previous_generation + 1):
            raise EvidenceRejected("custody generation discontinuity")
        if previous_successor is not None and doc["previous_digest"] != previous_successor:
            raise EvidenceRejected("custody history fork")
        state = {k: doc[k] for k in ("sequence", "head", "root_id")}
        if type(doc["receipts"]) is not list:
            raise EvidenceRejected("invalid custody receipt list")
        receipts = []
        for encoded in doc["receipts"]:
            if type(encoded) is not str:
                raise EvidenceRejected("invalid receipt encoding")
            try:
                receipt = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError, binascii.Error) as exc:
                raise EvidenceRejected("invalid encoded receipt") from exc
            receipts.append(receipt)
        verify_receipts(generation, doc["previous_digest"], doc["successor_digest"],
                        state, receipts, pinned_custodians)
        previous_successor = doc["successor_digest"]
        previous_generation = generation
        previous_journal = recorded_digest
    if previous_journal != independently_pinned_head:
        raise EvidenceRejected("local custody history rolled back or forked")
    return {"ordinal": len(rows), "latest_digest": previous_journal,
            "generation": previous_generation, "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, pinned_custodians)
        con.execute("COMMIT")
        return result


def append(path: Path, independently_pinned_expected_head: str,
           register: Path, checkpoint_signer: Ed25519PublicKey,
           genesis_digest: str, external_latest_digest: str,
           roots: tuple[Path, Path, Path],
           pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    # All source roots and custody signatures are checked on every append.
    pending = inspect_pending(register, checkpoint_signer, genesis_digest,
                              external_latest_digest, roots, pinned_custodians)
    receipts = collect(roots, pinned_custodians)
    parsed = strictly_parse(receipts[0], RECEIPT_FIELDS)
    generation = pending["generation"]
    state = {k: parsed[k] for k in ("sequence", "head", "root_id")}
    verify_receipts(generation, pending["previous_digest"], pending["latest_digest"],
                    state, receipts, pinned_custodians)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_expected_head, pinned_custodians)
            if prior["ordinal"] >= 10000:
                raise EvidenceRejected("custody journal capacity reached")
            if prior["ordinal"] and generation != prior["generation"] + 1:
                raise EvidenceRejected("replayed or missing custody generation")
            if prior["ordinal"]:
                last = strictly_parse(con.execute(
                    "SELECT payload FROM entries WHERE ordinal=?",
                    (prior["ordinal"],)).fetchone()[0], FIELDS)
                if pending["previous_digest"] != last["successor_digest"]:
                    raise EvidenceRejected("conflicting custody succession")
            doc = {"version": VERSION, "ordinal": prior["ordinal"] + 1,
                   "previous_journal_digest": prior["latest_digest"],
                   "generation": generation,
                   "previous_digest": pending["previous_digest"],
                   "successor_digest": pending["latest_digest"],
                   **state, "receipts": [base64.b64encode(raw).decode("ascii")
                                         for raw in receipts],
                   "decision": "HOLD", "authorization": "DENY"}
            raw = serialize(doc)
            hashed = sha(raw)
            con.execute("INSERT INTO entries VALUES (?,?,?,?)",
                        (doc["ordinal"], prior["latest_digest"], raw, hashed))
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    # Caller must anchor this new digest separately; this module does not.
    return {"ordinal": doc["ordinal"], "latest_digest": hashed,
            "generation": generation, "decision": "HOLD", "authorization": "DENY"}
