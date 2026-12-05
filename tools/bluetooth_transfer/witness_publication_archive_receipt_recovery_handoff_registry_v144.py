"""PALACO Bluetooth v14.4 — locally durable signed recovery handoff register.

Each event proves independent replay of a v14.3 portable recovery handoff,
including BOTH recipient signatures and the original v14.2 recovery history.
Two separately trusted register archivists sign the exact transferred bundle,
independent historic head/count, registry sequence, predecessor and nonce.
SQLite BEGIN IMMEDIATE and exact externally pinned history prevent concurrent
stale local writes; UNIQUE constraints reject reused bundles and nonces.
Verifier replays every original v14.3 archive, every v14.4 signature and
the entire historical hash chain against independent high-water head/count.

Local durability is not an externally persisted high-water pin, remote
delivery receipt, consensus, authorization or release. GO-13 HOLD/DENY.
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
from witness_publication_archive_receipt_recovery_handoff_v143 import verify_handoff

VERSION = "PALACO-BT-CI-SIGNED-RECOVERY-HANDOFF-REGISTRY-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "bundle_digest", "history_head", "history_count",
          "recipient_ids", "archivist_ids", "decision",
          "authorization", "signatures"}
MAX_EVENT = 8192
MAX_ENTRIES = 10000
MAX_DB = 16 * 1024 * 1024
SCHEMA = """CREATE TABLE recovery_handoff_events (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 event_digest TEXT NOT NULL UNIQUE,
 bundle_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""
SOURCE_FIELDS = {"raw", "independent_bundle_digest", "independent_head",
                 "independent_count", "independently_pinned_snapshot_digests",
                 "independent_sources", "trusted_archivists",
                 "trusted_recipients", "nonce"}


def _archivists(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or
            not isinstance(key, Ed25519PublicKey) or public_id(key) != identity
            for identity, key in roster.items())):
        raise EvidenceRejected("two separately trusted registry archivists required")
    return roster


def _source(source: dict) -> dict:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("complete independently pinned portable history required")
    checked = verify_handoff(**source)
    if (checked["status"] != "VERIFIED_PINNED_PORTABLE_RECOVERY_HISTORY_HANDOFF"
            or checked["decision"] != "HOLD"
            or checked["authorization"] != "DENY"
            or checked["bundle_digest"] != source["independent_bundle_digest"]
            or checked["entries"] != source["independent_count"]
            or checked["latest_digest"] != source["independent_head"]):
        raise EvidenceRejected("recovery transfer not independently verified")
    return checked


def _body(source: dict, checked: dict, sequence: int,
          previous_digest: str, nonce: str,
          trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(previous_digest)
    check_hex(nonce)
    _archivists(trusted_archivists)
    if (type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES
            or source["nonce"] != nonce):
        raise EvidenceRejected("invalid registry sequence or source nonce")
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous_digest, "nonce": nonce,
            "bundle_digest": checked["bundle_digest"],
            "history_head": checked["latest_digest"],
            "history_count": checked["entries"],
            "recipient_ids": checked["recipients"],
            "archivist_ids": sorted(trusted_archivists),
            "decision": "HOLD", "authorization": "DENY"}


def create_event(source: dict, sequence: int, previous_digest: str,
                 nonce: str, archivists: tuple[Ed25519PrivateKey,
                                               Ed25519PrivateKey]) -> bytes:
    if type(archivists) is not tuple or len(archivists) != 2:
        raise EvidenceRejected("exactly two registry signing archivists required")
    trusted = {public_id(k.public_key()): k.public_key() for k in archivists}
    _archivists(trusted)
    checked = _source(source)
    body = _body(source, checked, sequence, previous_digest, nonce, trusted)
    signatures = {public_id(key.public_key()): base64.b64encode(
        key.sign(serialize(body))).decode("ascii") for key in archivists}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_EVENT:
        raise EvidenceRejected("historical recovery handoff event oversized")
    return raw


def verify_event(raw: bytes, independent_event_digest: str,
                 source: dict, sequence: int, previous_digest: str,
                 nonce: str,
                 trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_event_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_EVENT
            or digest(raw) != independent_event_digest):
        raise EvidenceRejected("historical handoff event absent or unpinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical handoff event")
    checked = _source(source)
    body = _body(source, checked, sequence, previous_digest,
                 nonce, trusted_archivists)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("signed recovery handoff history diverges")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_archivists):
        raise EvidenceRejected("both archive register signatures required")
    for identity, key in trusted_archivists.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature representation")
            signature = base64.b64decode(encoded, validate=True)
            if (len(signature) != 64 or
                    base64.b64encode(signature).decode("ascii") != encoded):
                raise ValueError("noncanonical signature")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged recovery register archivist") from exc
    return {"status": "VERIFIED_PINNED_SIGNED_RECOVERY_HANDOFF_EVENT",
            "event_digest": independent_event_digest,
            "bundle_digest": checked["bundle_digest"],
            "history_head": checked["latest_digest"],
            "history_count": checked["entries"],
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("handoff registry exists or unsafe parent")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("handoff register missing, symlinked or oversized")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _replay(con: sqlite3.Connection, independent_head: str,
            independent_count: int, independent_sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_head)
    _archivists(trusted_archivists)
    if (type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES
            or type(independent_sources) is not list
            or len(independent_sources) != independent_count):
        raise EvidenceRejected("independent handoff register count mismatch")
    rows = con.execute(
        "SELECT sequence,event_digest,bundle_digest,nonce,payload "
        "FROM recovery_handoff_events ORDER BY sequence").fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or unanchored handoff register events")
    previous = ZERO
    used_bundles = set()
    used_nonces = set()
    for seq, (number, event_hash, bundle_hash, nonce, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != seq
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT
                or digest(raw) != event_hash
                or bundle_hash in used_bundles or nonce in used_nonces):
            raise EvidenceRejected("corrupted, duplicated or skipped handoff history")
        doc = strictly_parse(raw, FIELDS)
        if (serialize(doc) != raw or doc["bundle_digest"] != bundle_hash
                or doc["nonce"] != nonce or doc["previous_digest"] != previous):
            raise EvidenceRejected("handoff index or predecessor changed")
        verified = verify_event(raw, event_hash, independent_sources[seq - 1],
                                seq, previous, nonce, trusted_archivists)
        if verified["bundle_digest"] != bundle_hash:
            raise EvidenceRejected("signed handoff bundle index inconsistent")
        used_bundles.add(bundle_hash)
        used_nonces.add(nonce)
        previous = event_hash
    if previous != independent_head:
        raise EvidenceRejected("handoff history rollback or externally pinned split view")
    return {"status": "VERIFIED_PINNED_SIGNED_HANDOFF_REGISTRY",
            "entries": independent_count, "latest_digest": previous,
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
        raise EvidenceRejected("complete externally retained prior handoff sources required")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = _replay(con, pinned_prior_head, len(prior_sources),
                            prior_sources, trusted_archivists)
            seq = prior["entries"] + 1
            if seq > MAX_ENTRIES:
                raise EvidenceRejected("handoff register at capacity")
            checked = verify_event(raw, digest(raw), next_source, seq,
                                   pinned_prior_head, nonce, trusted_archivists)
            con.execute("INSERT INTO recovery_handoff_events VALUES (?,?,?,?,?)",
                        (seq, digest(raw), checked["bundle_digest"], nonce, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("handoff replay, duplicate nonce or concurrent write") from exc
        except sqlite3.OperationalError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("atomic handoff registry write denied") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"status": "LOCAL_HANDOFF_REGISTRATION_REQUIRES_INDEPENDENT_ANCHOR",
            "entries": seq, "latest_digest": digest(raw),
            "decision": "HOLD", "authorization": "DENY"}
