"""PALACO Bluetooth v14.9 — durable signed checkpoint-fork incident ledger.

Every row binds an original independently pinned v14.8 dual-witness
incident, both complete v14.6 branch histories and their external anchors.
Two *separately trusted* ledger archivists sign the exact incident hash,
canonical conflicting successor pair, sequence, predecessor digest and nonce.
SQLite BEGIN IMMEDIATE serializes local competing writers. Full inspection
independently replays every incident and both complete original histories,
checks every archivist signature and unique branch-pair, nonce and digest,
and compares all rows with externally retained high-water head/count.

Local commit is not an independent global publication, receipt delivery,
or authority to resolve a fork, revoke a key or release software.
GO-13 DRAFT / HOLD / DENY. No merge or deployment.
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
from witness_publication_archive_receipt_checkpoint_fork_incident_v148 import (
    verify_incident,
)

VERSION = "PALACO-BT-CI-SIGNED-CHECKPOINT-FORK-INCIDENT-LEDGER-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "incident_digest", "fork_pair_digest", "predecessor_head",
          "shared_checkpoints", "archivist_ids", "decision",
          "authorization", "signatures"}
SOURCE_FIELDS = {"raw", "independent_incident_digest", "first",
                 "second", "nonce", "independently_trusted_witnesses"}
MAX_RECORD = 8192
MAX_ENTRIES = 10000
MAX_DB = 16 * 1024 * 1024
SCHEMA = """CREATE TABLE checkpoint_fork_incidents (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 incident_digest TEXT NOT NULL UNIQUE,
 fork_pair_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _archivists(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted fork ledger archivists required")
    return roster


def _original(source: dict) -> dict:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("full independently pinned original fork incident required")
    verified = verify_incident(**source)
    if (verified["status"] != "VERIFIED_PINNED_DUAL_WITNESS_CHECKPOINT_FORK_INCIDENT"
            or verified["classification"] != "CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS"
            or verified["decision"] != "HOLD"
            or verified["authorization"] != "DENY"
            or verified["incident_digest"] != source["independent_incident_digest"]):
        raise EvidenceRejected("incident not independently verified against original branches")
    return verified


def _fork_pair(verified: dict) -> str:
    # Normalize branch order: publishing the exact same fork in reverse
    # order must not create another registry event.
    pair = sorted((verified["first_successor_head"],
                   verified["second_successor_head"]))
    if pair[0] == pair[1]:
        raise EvidenceRejected("incident branches do not actually conflict")
    return digest(serialize({
        "predecessor_head": verified["shared_predecessor_head"],
        "successor_heads": pair,
    }))


def _body(original: dict, verified: dict, sequence: int,
          previous_digest: str, nonce: str,
          archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(previous_digest)
    check_hex(nonce)
    _archivists(archivists)
    if (type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES
            or original["nonce"] != nonce):
        raise EvidenceRejected("invalid fork register sequence or original nonce")
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous_digest, "nonce": nonce,
            "incident_digest": verified["incident_digest"],
            "fork_pair_digest": _fork_pair(verified),
            "predecessor_head": verified["shared_predecessor_head"],
            "shared_checkpoints": verified["shared_checkpoints"],
            "archivist_ids": sorted(archivists),
            "decision": "HOLD", "authorization": "DENY"}


def create_record(original: dict, sequence: int, previous_digest: str,
                  nonce: str,
                  archivists: tuple[Ed25519PrivateKey,
                                   Ed25519PrivateKey]) -> bytes:
    if type(archivists) is not tuple or len(archivists) != 2:
        raise EvidenceRejected("two independent incident archive signers required")
    roster = {public_id(key.public_key()): key.public_key() for key in archivists}
    verified = _original(original)
    body = _body(original, verified, sequence, previous_digest, nonce, roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in archivists}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_RECORD:
        raise EvidenceRejected("checkpoint incident registry record oversized")
    return raw


def verify_record(raw: bytes, independent_record_digest: str,
                  original: dict, sequence: int, previous_digest: str,
                  nonce: str, trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_record_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_RECORD
            or digest(raw) != independent_record_digest):
        raise EvidenceRejected("incident registry record not independently pinned")
    document = strictly_parse(raw, FIELDS)
    if serialize(document) != raw:
        raise EvidenceRejected("noncanonical checkpoint incident registry record")
    verified = _original(original)
    body = _body(original, verified, sequence, previous_digest,
                 nonce, trusted_archivists)
    if {key: value for key, value in document.items() if key != "signatures"} != body:
        raise EvidenceRejected("registry record binds another original fork or predecessor")
    signatures = document["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_archivists):
        raise EvidenceRejected("missing one independent incident archivist signature")
    for identity, key in trusted_archivists.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text archive signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical archive signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged independent incident archivist signature") from exc
    return {"status": "VERIFIED_PINNED_SIGNED_CHECKPOINT_FORK_RECORD",
            "record_digest": independent_record_digest,
            "incident_digest": verified["incident_digest"],
            "fork_pair_digest": body["fork_pair_digest"],
            "predecessor_head": body["predecessor_head"],
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("checkpoint incident registry target already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("checkpoint incident registry missing, unsafe or oversized")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _replay(con: sqlite3.Connection, independent_head: str,
            independent_count: int, original_sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_head)
    _archivists(trusted_archivists)
    if (type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES
            or type(original_sources) is not list
            or len(original_sources) != independent_count):
        raise EvidenceRejected("incident register external high-water count differs")
    rows = con.execute(
        "SELECT sequence,record_digest,incident_digest,fork_pair_digest,nonce,payload "
        "FROM checkpoint_fork_incidents ORDER BY sequence").fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("missing or unanchored incident register history")
    prior = ZERO
    incident_hashes = set()
    fork_pairs = set()
    nonces = set()
    for seq, (number, record_hash, incident_hash, fork_pair, nonce, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != seq
                or type(raw) is not bytes or not raw or len(raw) > MAX_RECORD
                or digest(raw) != record_hash
                or incident_hash in incident_hashes
                or fork_pair in fork_pairs or nonce in nonces):
            raise EvidenceRejected("duplicate or corrupted historical fork incident")
        document = strictly_parse(raw, FIELDS)
        if (serialize(document) != raw or document["incident_digest"] != incident_hash
                or document["fork_pair_digest"] != fork_pair
                or document["nonce"] != nonce
                or document["previous_digest"] != prior):
            raise EvidenceRejected("fork incident secondary index or predecessor changed")
        checked = verify_record(raw, record_hash, original_sources[seq - 1],
                                seq, prior, nonce, trusted_archivists)
        if (checked["incident_digest"] != incident_hash
                or checked["fork_pair_digest"] != fork_pair):
            raise EvidenceRejected("original signed fork no longer matches register")
        incident_hashes.add(incident_hash)
        fork_pairs.add(fork_pair)
        nonces.add(nonce)
        prior = record_hash
    if prior != independent_head:
        raise EvidenceRejected("historical fork incident register rollback or split view")
    return {"status": "VERIFIED_PINNED_CHECKPOINT_FORK_INCIDENT_HISTORY",
            "entries": independent_count, "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independent_head: str, independent_count: int,
            original_sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN")
            outcome = _replay(con, independent_head, independent_count,
                              original_sources, trusted_archivists)
            con.execute("COMMIT")
            return outcome
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise


def append(path: Path, independently_pinned_prior_head: str,
           prior_original_sources: list[dict], raw: bytes, original: dict,
           nonce: str, trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_prior_head)
    if type(prior_original_sources) is not list:
        raise EvidenceRejected("original independently sourced prior incidents required")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = _replay(con, independently_pinned_prior_head,
                            len(prior_original_sources), prior_original_sources,
                            trusted_archivists)
            seq = prior["entries"] + 1
            if seq > MAX_ENTRIES:
                raise EvidenceRejected("checkpoint incident ledger at capacity")
            checked = verify_record(
                raw, digest(raw), original, seq, independently_pinned_prior_head,
                nonce, trusted_archivists)
            con.execute(
                "INSERT INTO checkpoint_fork_incidents VALUES (?,?,?,?,?,?)",
                (seq, digest(raw), checked["incident_digest"],
                 checked["fork_pair_digest"], nonce, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate fork pair, incident, nonce or racing writer") from exc
        except sqlite3.OperationalError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("atomic checkpoint incident registration failed closed") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"status": "LOCAL_CHECKPOINT_FORK_EVENT_REQUIRES_INDEPENDENT_ANCHOR",
            "entries": seq, "latest_digest": digest(raw),
            "decision": "HOLD", "authorization": "DENY"}
