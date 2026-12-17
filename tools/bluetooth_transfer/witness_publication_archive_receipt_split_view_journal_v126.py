"""PALACO Bluetooth v12.6 — deny-only dual-custodian split-view conflict journal.

Both original v12.4 transition claims are independently reverified against
their own pinned before/after histories. Two different independent custodian
keys sign the SAME conflict pair and journal predecessor. SQLite append is
atomic locally, not with off-device pins. No resolution, release or authority.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_transition_journal_v125 import (
    _source, inspect_split_view,
)

VERSION = "PALACO-BT-CI-SPLIT-VIEW-CONFLICT-JOURNAL-V1"
RECEIPT_VERSION = "PALACO-BT-CI-SPLIT-VIEW-CUSTODIAN-RECEIPT-V1"
EVENT_FIELDS = {"version", "sequence", "previous_digest", "claim_a", "claim_b",
                "predecessor_head", "predecessor_registry", "predecessor_sequence",
                "receipts", "decision", "authorization"}
RECEIPT_FIELDS = {"version", "sequence", "previous_digest", "claim_a", "claim_b",
                  "custodian_id", "decision", "authorization", "signature"}
SCHEMA = """CREATE TABLE split_view_conflicts (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 pair_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""
MAX_ENTRIES = 10000
MAX_EVENT = 8192
MAX_RECEIPT = 4096
SOURCE_FIELDS = {"claim_a", "claim_b", "source_a", "source_b", "custodians"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("split-view journal already exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("split-view journal missing or symlinked")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _pair(source: dict) -> tuple[dict, str, str]:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("incomplete independent conflict evidence")
    a, b = source["claim_a"], source["claim_b"]
    if type(a) is not bytes or type(b) is not bytes or a == b:
        raise EvidenceRejected("two distinct original signed claims required")
    if type(source["source_a"]) is not dict or type(source["source_b"]) is not dict:
        raise EvidenceRejected("independent source snapshots missing")
    finding = inspect_split_view(a, b, source["source_a"], source["source_b"])
    if finding["classification"] != "CONFLICTING_SIGNED_SUCCESSORS":
        raise EvidenceRejected("no independently verified signed conflict")
    first = _source(source["source_a"])
    second = _source(source["source_b"])
    if (first["prior_head"] != second["prior_head"]
            or first["prior_registry"] != second["prior_registry"]
            or first["prior_sequence"] != second["prior_sequence"]):
        raise EvidenceRejected("claims do not fork from the same predecessor")
    x, y = sorted((digest(a), digest(b)))
    return first, x, y


def _receipt_body(sequence: int, predecessor: str, a: str, b: str,
                  custodian: Ed25519PublicKey) -> dict:
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid conflict sequence")
    for value in (predecessor, a, b):
        check_hex(value)
    if a >= b:
        raise EvidenceRejected("noncanonical conflict pair")
    return {"version": RECEIPT_VERSION, "sequence": sequence,
            "previous_digest": predecessor, "claim_a": a, "claim_b": b,
            "custodian_id": public_id(custodian),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(sequence: int, predecessor: str, claim_a: str, claim_b: str,
                 custodian: Ed25519PrivateKey) -> bytes:
    body = _receipt_body(sequence, predecessor, claim_a, claim_b,
                         custodian.public_key())
    raw = serialize({**body, "signature": base64.b64encode(
        custodian.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_RECEIPT:
        raise EvidenceRejected("oversized custodian signature")
    return raw


def _verify_receipts(receipts: list[bytes], sequence: int, predecessor: str,
                     a: str, b: str,
                     roster: dict[str, Ed25519PublicKey]) -> None:
    if (type(receipts) is not list or len(receipts) != 2 or type(roster) is not dict
            or len(roster) < 2):
        raise EvidenceRejected("exactly two independent custody receipts required")
    identities = set()
    for raw in receipts:
        if type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT:
            raise EvidenceRejected("invalid signed custodian receipt")
        doc = strictly_parse(raw, RECEIPT_FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical signed custody receipt")
        identity = doc["custodian_id"]
        if (type(identity) is not str or identity not in roster
                or identity in identities or public_id(roster[identity]) != identity):
            raise EvidenceRejected("duplicate or untrusted custodian")
        expected = _receipt_body(sequence, predecessor, a, b, roster[identity])
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("custodian signed different conflict")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("signature must be text")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature length")
            roster[identity].verify(signature, serialize(expected))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("invalid custodian signature") from exc
        identities.add(identity)


def _event(number: int, predecessor: str, transition: dict,
           a: str, b: str, receipts: list[bytes]) -> dict:
    return {"version": VERSION, "sequence": number,
            "previous_digest": predecessor, "claim_a": a, "claim_b": b,
            "predecessor_head": transition["prior_head"],
            "predecessor_registry": transition["prior_registry"],
            "predecessor_sequence": transition["prior_sequence"],
            "receipts": [base64.b64encode(raw).decode("ascii") for raw in receipts],
            "decision": "HOLD", "authorization": "DENY"}


def replay(con: sqlite3.Connection, independent_head: str,
           independent_count: int, independent_sources: list[dict]) -> dict:
    check_hex(independent_head)
    if (type(independent_count) is not int or not 0 <= independent_count <= MAX_ENTRIES
            or type(independent_sources) is not list
            or len(independent_sources) != independent_count):
        raise EvidenceRejected("independent conflict count mismatch")
    rows = con.execute(
        "SELECT sequence,pair_digest,event_digest,payload "
        "FROM split_view_conflicts ORDER BY sequence").fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or unexpected split-view record")
    prior = ZERO
    used_pairs = set()
    for number, (seq, pair_hash, event_hash, raw) in enumerate(rows, 1):
        if (type(seq) is not int or seq != number
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT
                or digest(raw) != event_hash):
            raise EvidenceRejected("split-view history altered, skipped or truncated")
        source = independent_sources[number - 1]
        transition, a, b = _pair(source)
        if pair_hash != digest(serialize({"claim_a": a, "claim_b": b})) or pair_hash in used_pairs:
            raise EvidenceRejected("duplicated or substituted signed conflict")
        doc = strictly_parse(raw, EVENT_FIELDS)
        if serialize(doc) != raw or type(doc["receipts"]) is not list or len(doc["receipts"]) != 2:
            raise EvidenceRejected("noncanonical conflict record")
        receipts = []
        for encoded in doc["receipts"]:
            if type(encoded) is not str:
                raise EvidenceRejected("invalid receipt encoding")
            try:
                receipts.append(base64.b64decode(encoded, validate=True))
            except (TypeError, ValueError, binascii.Error) as exc:
                raise EvidenceRejected("invalid receipt base64") from exc
        _verify_receipts(receipts, number, prior, a, b, source["custodians"])
        if doc != _event(number, prior, transition, a, b, receipts):
            raise EvidenceRejected("signed conflict source does not match local record")
        used_pairs.add(pair_hash)
        prior = event_hash
    if prior != independent_head:
        raise EvidenceRejected("independent conflict journal rollback")
    return {"entries": len(rows), "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independent_head: str, independent_count: int,
            independent_sources: list[dict]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independent_head, independent_count, independent_sources)
        con.execute("COMMIT")
        return result


def append(path: Path, independent_prior_head: str,
           independent_prior_sources: list[dict], new_source: dict,
           receipts: list[bytes]) -> dict:
    check_hex(independent_prior_head)
    transition, a, b = _pair(new_source)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independent_prior_head,
                           len(independent_prior_sources), independent_prior_sources)
            number = prior["entries"] + 1
            if number > MAX_ENTRIES:
                raise EvidenceRejected("split-view journal full")
            _verify_receipts(receipts, number, independent_prior_head,
                             a, b, new_source["custodians"])
            event = _event(number, independent_prior_head, transition, a, b, receipts)
            raw = serialize(event)
            if len(raw) > MAX_EVENT:
                raise EvidenceRejected("split-view record too large")
            event_hash = digest(raw)
            pair_hash = digest(serialize({"claim_a": a, "claim_b": b}))
            con.execute("INSERT INTO split_view_conflicts VALUES (?,?,?,?)",
                        (number, pair_hash, event_hash, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or racing conflict registration") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"entries": number, "latest_digest": event_hash,
            "status": "LOCAL_CONFLICT_REQUIRES_INDEPENDENT_ANCHOR",
            "decision": "HOLD", "authorization": "DENY"}
