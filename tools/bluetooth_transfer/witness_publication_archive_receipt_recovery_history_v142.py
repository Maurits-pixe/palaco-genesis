"""PALACO Bluetooth v14.2: append-only signed recovery assessment history.

Every entry binds a separately pinned v14.1 dual-auditor recovery ticket and a
read-only *reverified* assessment against the historical SQLite snapshot used
for that assessment. Two independently trusted recovery archivists sign the
exact assessment, its predecessor, sequence and an externally supplied nonce.
An append-only SQLite reference ledger rejects duplicate ticket digests,
candidate digests, nonces and sequence races. Inspection replays every original
signed v14.1 ticket, source snapshot and v14.2 archive signature against an
independently retained high-water digest and count. Historical snapshot files
must be retained immutably outside this register; a path alone is not a pin.

This never retries a transaction, changes external anchors or authorizes
release. Local commit cannot advance external high-water. GO-13 HOLD/DENY.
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
from witness_publication_archive_receipt_comparison_recovery_v141 import inspect_recovery

VERSION = "PALACO-BT-CI-SIGNED-INTERRUPTED-RECOVERY-HISTORY-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce", "ticket_digest",
          "candidate_digest", "source_snapshot_digest", "classification",
          "observed_count", "observed_head", "archivist_ids",
          "decision", "authorization", "signatures"}
MAX_RECORD = 8192
MAX_ENTRIES = 10000
MAX_DB = 16 * 1024 * 1024
SCHEMA = """CREATE TABLE comparison_recovery_history (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 ticket_digest TEXT NOT NULL UNIQUE,
 candidate_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _archivists(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted recovery archivists required")
    return roster


def _snapshot_pin(source: dict) -> str:
    """Bind immutable SQLite source bytes, rather than a mutable path string."""
    path = source.get("path") if type(source) is dict else None
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("historical recovery source snapshot unavailable")
    value = source.get("independent_snapshot_digest")
    check_hex(value)
    if digest(path.read_bytes()) != value:
        raise EvidenceRejected("historical SQLite recovery snapshot changed")
    return value


def _assessment(source: dict) -> dict:
    if type(source) is not dict or set(source) != {
            "path", "independent_snapshot_digest", "ticket",
            "independent_ticket_digest", "candidate",
            "independent_prior_head", "independent_prior_count",
            "independent_prior_sources", "independent_source",
            "trusted_custodians", "trusted_auditors"}:
        raise EvidenceRejected("complete independently sourced recovery evidence required")
    _snapshot_pin(source)
    checked = inspect_recovery(**{
        key: value for key, value in source.items()
        if key != "independent_snapshot_digest"})
    if (checked["status"] != "VERIFIED_PINNED_READ_ONLY_COMMIT_RECOVERY"
            or checked["decision"] != "HOLD"
            or checked["authorization"] != "DENY"
            or checked["ticket_digest"] != source["independent_ticket_digest"]):
        raise EvidenceRejected("historical assessment not independently verified")
    return checked


def _body(source: dict, checked: dict, sequence: int,
          previous_digest: str, nonce: str,
          archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(previous_digest)
    check_hex(nonce)
    _archivists(archivists)
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid recovery history sequence")
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous_digest, "nonce": nonce,
            "ticket_digest": checked["ticket_digest"],
            "candidate_digest": checked["candidate_digest"],
            "source_snapshot_digest": source["independent_snapshot_digest"],
            "classification": checked["classification"],
            "observed_count": checked["observed_count"],
            "observed_head": checked["observed_head"],
            "archivist_ids": sorted(archivists),
            "decision": "HOLD", "authorization": "DENY"}


def create_record(source: dict, sequence: int, previous_digest: str,
                  nonce: str,
                  archivists: tuple[Ed25519PrivateKey,
                                   Ed25519PrivateKey]) -> bytes:
    if type(archivists) is not tuple or len(archivists) != 2:
        raise EvidenceRejected("two independent recovery history signers required")
    roster = {public_id(key.public_key()): key.public_key() for key in archivists}
    checked = _assessment(source)
    body = _body(source, checked, sequence, previous_digest, nonce, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in archivists}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_RECORD:
        raise EvidenceRejected("signed recovery assessment oversized")
    return raw


def verify_record(raw: bytes, independent_record_digest: str,
                  source: dict, sequence: int, previous_digest: str,
                  nonce: str, trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_record_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_RECORD
            or digest(raw) != independent_record_digest):
        raise EvidenceRejected("signed recovery assessment not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical recovery assessment")
    checked = _assessment(source)
    body = _body(source, checked, sequence, previous_digest, nonce,
                 trusted_archivists)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("historical assessment source or classification substituted")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_archivists):
        raise EvidenceRejected("two original archive signatures required")
    for identity, key in trusted_archivists.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("signature must be text")
            sig = base64.b64decode(encoded, validate=True)
            if (len(sig) != 64 or base64.b64encode(sig).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 signature")
            key.verify(sig, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged recovery archive signature") from exc
    return {"status": "VERIFIED_PINNED_SIGNED_RECOVERY_ASSESSMENT",
            "record_digest": independent_record_digest,
            "ticket_digest": checked["ticket_digest"],
            "candidate_digest": checked["candidate_digest"],
            "source_snapshot_digest": source["independent_snapshot_digest"],
            "classification": checked["classification"],
            "observed_head": checked["observed_head"],
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("recovery history destination already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("recovery history archive unavailable or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _replay(con: sqlite3.Connection, independent_head: str,
            independent_count: int, sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_head)
    _archivists(trusted_archivists)
    if (type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES
            or type(sources) is not list or len(sources) != independent_count):
        raise EvidenceRejected("recovery history independent high-water count differs")
    rows = con.execute(
        "SELECT sequence,record_digest,ticket_digest,candidate_digest,nonce,payload "
        "FROM comparison_recovery_history ORDER BY sequence").fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or additional signed recovery history rows")
    prior = ZERO
    used_tickets = set()
    used_candidates = set()
    used_nonces = set()
    for seq, (number, record_hash, ticket_hash, candidate_hash, nonce, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != seq
                or type(raw) is not bytes or len(raw) > MAX_RECORD
                or digest(raw) != record_hash
                or ticket_hash in used_tickets or candidate_hash in used_candidates
                or nonce in used_nonces):
            raise EvidenceRejected("tampered, reused or missing signed recovery event")
        doc = strictly_parse(raw, FIELDS)
        if (serialize(doc) != raw or doc["ticket_digest"] != ticket_hash
                or doc["candidate_digest"] != candidate_hash or doc["nonce"] != nonce):
            raise EvidenceRejected("recovery archive secondary index differs from original")
        verified = verify_record(raw, record_hash, sources[seq - 1], seq,
                                 prior, nonce, trusted_archivists)
        if verified["ticket_digest"] != ticket_hash or verified["candidate_digest"] != candidate_hash:
            raise EvidenceRejected("recovery row no longer describes original ticket")
        used_tickets.add(ticket_hash)
        used_candidates.add(candidate_hash)
        used_nonces.add(nonce)
        prior = record_hash
    if prior != independent_head:
        raise EvidenceRejected("historical recovery register rollback or split view")
    return {"status": "VERIFIED_PINNED_RECOVERY_ASSESSMENT_HISTORY",
            "entries": len(rows), "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independent_head: str, independent_count: int,
            independent_sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN")
            outcome = _replay(con, independent_head, independent_count,
                              independent_sources, trusted_archivists)
            con.execute("COMMIT")
            return outcome
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise


def append(path: Path, pinned_prior_head: str, prior_sources: list[dict],
           raw: bytes, next_source: dict, nonce: str,
           trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(pinned_prior_head)
    if type(prior_sources) is not list:
        raise EvidenceRejected("independent prior recovery sources required")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = _replay(con, pinned_prior_head, len(prior_sources),
                            prior_sources, trusted_archivists)
            seq = prior["entries"] + 1
            if seq > MAX_ENTRIES:
                raise EvidenceRejected("recovery archive capacity reached")
            verified = verify_record(raw, digest(raw), next_source, seq,
                                     pinned_prior_head, nonce, trusted_archivists)
            con.execute(
                "INSERT INTO comparison_recovery_history VALUES (?,?,?,?,?,?)",
                (seq, digest(raw), verified["ticket_digest"],
                 verified["candidate_digest"], nonce, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate recovery ticket, candidate, nonce or racing writer") from exc
        except sqlite3.OperationalError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("atomic recovery history insert failed closed") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"status": "LOCAL_SIGNED_RECOVERY_HISTORY_REQUIRES_EXTERNAL_ANCHOR",
            "entries": seq, "latest_digest": digest(raw),
            "decision": "HOLD", "authorization": "DENY"}
