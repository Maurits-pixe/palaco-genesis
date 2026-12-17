"""PALACO Bluetooth v14.0 — locally durable witnessed-comparison receipt ledger.

The only accepted ledger payload is a canonical, dual-signed v13.9 receipt.
Each historical entry replays both original v13.7 reports and all nested
independently pinned evidence, checks custody signatures, hash predecessor,
unique ordered pairs and nonces. SQLite BEGIN IMMEDIATE serializes competing
local writers and an explicit prior head/count implements optimistic CAS.

A local COMMIT is NOT external trust-root advancement, independently
attested custody, consensus, or permission to release. GO-13 HOLD/DENY.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, strictly_parse, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_comparison_receipts_v139 import (
    FIELDS as RECEIPT_FIELDS, MAX_HISTORY, MAX_RECEIPT_BYTES,
    _roster, verify_receipt, replay_receipts,
)

SCHEMA = """CREATE TABLE comparison_receipts (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 prior_digest TEXT NOT NULL,
 receipt_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 pair_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""
MAX_DATABASE_BYTES = 16 * 1024 * 1024


def initialize(path: Path) -> None:
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("comparison ledger target exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DATABASE_BYTES):
        raise EvidenceRejected("local comparison ledger absent, unsafe or oversized")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _rows(con: sqlite3.Connection) -> list[tuple]:
    return con.execute(
        "SELECT sequence,prior_digest,receipt_digest,nonce,pair_digest,payload "
        "FROM comparison_receipts ORDER BY sequence").fetchall()


def _replay(con: sqlite3.Connection, independent_head: str,
            independent_count: int, independent_sources: list[dict],
            custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_head)
    _roster(custodians)
    if (type(independent_count) is not int
            or not 0 <= independent_count <= MAX_HISTORY
            or type(independent_sources) is not list
            or len(independent_sources) != independent_count):
        raise EvidenceRejected("independent local comparison high-water count mismatch")
    rows = _rows(con)
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or unanchored local comparison rows")
    receipts = []
    previous = ZERO
    for sequence, (number, prior, receipt_hash, nonce, pair_hash, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != sequence
                or type(prior) is not str or prior != previous
                or type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT_BYTES
                or receipt_hash != digest(raw)):
            raise EvidenceRejected("local comparison sequence or receipt digest manipulated")
        doc = strictly_parse(raw, RECEIPT_FIELDS)
        if serialize(doc) != raw or doc["nonce"] != nonce:
            raise EvidenceRejected("local comparison receipt payload substitution")
        pair = digest(serialize({
            "first_report": doc["first_report"], "second_report": doc["second_report"]}))
        if pair_hash != pair:
            raise EvidenceRejected("local comparison pair index substituted")
        previous = receipt_hash
        receipts.append(raw)
    checked = replay_receipts(
        receipts, independent_sources, independent_head, independent_count, custodians)
    if checked["authorization"] != "DENY" or checked["latest_digest"] != previous:
        raise EvidenceRejected("comparison receipt replay not deny-only")
    return checked


def inspect(path: Path, independent_head: str, independent_count: int,
            independent_sources: list[dict],
            trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN")
            checked = _replay(con, independent_head, independent_count,
                              independent_sources, trusted_custodians)
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {**checked, "status": "VERIFIED_PINNED_LOCAL_COMPARISON_LEDGER"}


def append(path: Path, pinned_prior_head: str,
           independent_prior_sources: list[dict],
           receipt: bytes, next_source: dict,
           trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    """Atomic local CAS; caller MUST independently pin result elsewhere."""
    check_hex(pinned_prior_head)
    _roster(trusted_custodians)
    if type(next_source) is not dict or set(next_source) != {"first", "second", "nonce"}:
        raise EvidenceRejected("new independently sourced comparison evidence incomplete")
    if type(receipt) is not bytes or len(receipt) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("new local receipt oversized or invalid")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = _replay(con, pinned_prior_head, len(independent_prior_sources),
                            independent_prior_sources, trusted_custodians)
            sequence = prior["entries"] + 1
            if sequence > MAX_HISTORY:
                raise EvidenceRejected("comparison ledger maximum history reached")
            verified = verify_receipt(
                receipt, digest(receipt), next_source["first"],
                next_source["second"], sequence, pinned_prior_head,
                next_source["nonce"], trusted_custodians)
            pair_hash = digest(serialize({
                "first_report": verified["first_report"],
                "second_report": verified["second_report"]}))
            con.execute(
                "INSERT INTO comparison_receipts VALUES (?,?,?,?,?,?)",
                (sequence, pinned_prior_head, digest(receipt),
                 next_source["nonce"], pair_hash, receipt))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate comparison pair, nonce or racing writer") from exc
        except sqlite3.OperationalError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("comparison ledger transaction failed closed") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"status": "LOCAL_COMPARISON_RECEIPT_REQUIRES_INDEPENDENT_ANCHOR",
            "entries": sequence, "latest_digest": digest(receipt),
            "decision": "HOLD", "authorization": "DENY"}
