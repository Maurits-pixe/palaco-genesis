"""PALACO Bluetooth v16.5 — durable signed attestation comparison evidence ledger.

Every row replays v16.4 and original sources before insertion or inspection.
Two ledger archivists sign the predecessor, sequence and comparison.
External head AND count are required. Semantic unordered history pairs
prevent replay by rewrapping or reversing archives. Local commit never
advances external trust. GO-13 DRAFT/HOLD/DENY.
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
from witness_publication_archive_receipt_attestation_history_proof_v164 import (
    verify_proof,
)

VERSION = "PALACO-BT-CI-SIGNED-ATTESTATION-COMPARISON-LEDGER-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "proof_digest", "archive_pair_digest", "classification",
          "first_head", "second_head", "shared_head", "shared_events",
          "archivist_ids", "decision", "authorization", "signatures"}
SOURCE_FIELDS = {"raw", "independent_proof_digest", "first",
                 "second", "nonce", "trusted_auditors"}
MAX_EVENT = 8192
MAX_ENTRIES = 10000
MAX_DB = 16 * 1024 * 1024
SCHEMA = """CREATE TABLE attestation_comparisons (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 event_digest TEXT NOT NULL UNIQUE,
 proof_digest TEXT NOT NULL UNIQUE,
 archive_pair_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _archivists(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted comparison archivists required")
    return roster


def _original(source: dict) -> dict:
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("complete original independently pinned v16.4 proof required")
    verified = verify_proof(**source)
    if (verified["status"] != "VERIFIED_PINNED_DUAL_WITNESS_ATTESTATION_REGISTER_ATTESTATION"
            or verified["decision"] != "HOLD"
            or verified["authorization"] != "DENY"
            or verified["proof_digest"] != source["independent_proof_digest"]):
        raise EvidenceRejected("original comparison proof does not verify")
    return verified


def _pair(source: dict, verified: dict) -> str:
    if verified["first_bundle_digest"] == verified["second_bundle_digest"]:
        raise EvidenceRejected("identical exact ZIP is not two received archives")
    histories = sorted((
        (verified["first_head"], source["first"]["independent_count"]),
        (verified["second_head"], source["second"]["independent_count"]),
    ))
    return digest(serialize({"domain": VERSION, "histories": histories}))


def _body(source: dict, verified: dict, sequence: int,
          previous_digest: str, nonce: str,
          archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(previous_digest)
    check_hex(nonce)
    _archivists(archivists)
    forbidden = set(source["trusted_auditors"])
    for side in (source["first"], source["second"]):
        forbidden.update(side["trusted_archivists"])
        forbidden.update(side["trusted_recipients"])
    if forbidden.intersection(archivists):
        raise EvidenceRejected("ledger archivists must be separate from direct source roles")
    if type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES:
        raise EvidenceRejected("invalid comparison registry sequence")
    # The original signed comparison nonce belongs to its own domain and is
    # verified by _original(). It MUST NOT equal the new ledger event nonce.
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous_digest, "nonce": nonce,
            "proof_digest": verified["proof_digest"],
            "archive_pair_digest": _pair(source, verified),
            "classification": verified["classification"],
            "first_head": verified["first_head"],
            "second_head": verified["second_head"],
            "shared_head": verified["shared_head"],
            "shared_events": verified["shared_events"],
            "archivist_ids": sorted(archivists),
            "decision": "HOLD", "authorization": "DENY"}


def create_record(original: dict, sequence: int, previous_digest: str,
                  nonce: str,
                  archivists: tuple[Ed25519PrivateKey,
                                   Ed25519PrivateKey]) -> bytes:
    if (type(archivists) is not tuple or len(archivists) != 2
            or any(not isinstance(k, Ed25519PrivateKey) for k in archivists)):
        raise EvidenceRejected("two independent comparison registry signers required")
    roster = {public_id(k.public_key()): k.public_key() for k in archivists}
    verified = _original(original)
    body = _body(original, verified, sequence, previous_digest, nonce, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in archivists}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_EVENT:
        raise EvidenceRejected("signed comparison registry event oversized")
    return raw


def verify_record(raw: bytes, independent_event_digest: str,
                  original: dict, sequence: int, previous_digest: str,
                  nonce: str, trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_event_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_EVENT
            or digest(raw) != independent_event_digest):
        raise EvidenceRejected("comparison archive event not independently pinned")
    document = strictly_parse(raw, FIELDS)
    if serialize(document) != raw:
        raise EvidenceRejected("noncanonical comparison archive event")
    checked = _original(original)
    body = _body(original, checked, sequence, previous_digest,
                 nonce, trusted_archivists)
    if serialize({key: value for key, value in document.items()
                  if key != "signatures"}) != serialize(body):
        raise EvidenceRejected("signed comparison event refers to another historical proof")
    signatures = document["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_archivists):
        raise EvidenceRejected("independent archive signer quorum incomplete")
    for identity, key in trusted_archivists.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text Ed25519 signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 archive signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged independent comparison archive signature") from exc
    return {"status": "VERIFIED_PINNED_SIGNED_ATTESTATION_COMPARISON_EVENT",
            "event_digest": independent_event_digest,
            "proof_digest": checked["proof_digest"],
            "archive_pair_digest": body["archive_pair_digest"],
            "classification": checked["classification"],
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("comparison registry destination already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path, read_only: bool) -> sqlite3.Connection:
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("comparison attestation archive unavailable or unsafe")
    mode = "ro" if read_only else "rw"
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode,
                          uri=True, isolation_level=None, timeout=5)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        if read_only:
            con.execute("PRAGMA query_only=ON")
        else:
            con.execute("PRAGMA synchronous=FULL")
        return con
    except Exception:
        con.close()
        raise


def _check_schema(con: sqlite3.Connection) -> None:
    schema = con.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
    ).fetchall()
    if schema != [("table", "attestation_comparisons", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected ledger schema, triggers or views")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected ledger journal mode")
    pages = con.execute("PRAGMA page_count").fetchone()[0]
    size = con.execute("PRAGMA page_size").fetchone()[0]
    if pages * size > MAX_DB:
        raise EvidenceRejected("comparison ledger size limit exceeded")


def _replay(con: sqlite3.Connection, independent_head: str,
            independent_count: int, originals: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    _check_schema(con)
    check_hex(independent_head)
    _archivists(trusted_archivists)
    if (type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES
            or type(originals) is not list or len(originals) != independent_count):
        raise EvidenceRejected("independent comparison archive history count mismatch")
    rows = con.execute(
        "SELECT sequence,event_digest,proof_digest,archive_pair_digest,nonce,payload "
        "FROM attestation_comparisons ORDER BY sequence LIMIT ?", (MAX_ENTRIES + 1,)).fetchall()
    if len(rows) != independent_count:
        raise EvidenceRejected("historical comparison archive count differs from external pin")
    prior = ZERO
    proof_pins = set()
    archive_pairs = set()
    nonces = set()
    for seq, (number, event_hash, proof_hash, pair_hash, nonce, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != seq
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT
                or digest(raw) != event_hash or proof_hash in proof_pins
                or pair_hash in archive_pairs or nonce in nonces):
            raise EvidenceRejected("repeated, skipped or corrupted historical comparison")
        doc = strictly_parse(raw, FIELDS)
        if (serialize(doc) != raw or doc["proof_digest"] != proof_hash
                or doc["archive_pair_digest"] != pair_hash
                or doc["nonce"] != nonce
                or doc["previous_digest"] != prior):
            raise EvidenceRejected("comparison archive index or prior digest corrupted")
        verified = verify_record(raw, event_hash, originals[seq - 1],
                                 seq, prior, nonce, trusted_archivists)
        if (verified["proof_digest"] != proof_hash
                or verified["archive_pair_digest"] != pair_hash):
            raise EvidenceRejected("original comparison evidence has changed")
        proof_pins.add(proof_hash)
        archive_pairs.add(pair_hash)
        nonces.add(nonce)
        prior = event_hash
    if prior != independent_head:
        raise EvidenceRejected("comparison attestation history rolled back or split")
    return {"status": "VERIFIED_PINNED_SIGNED_ATTESTATION_COMPARISON_HISTORY",
            "entries": independent_count, "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independent_head: str, independent_count: int,
            original_sources: list[dict],
            trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path, read_only=True)) as con:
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
           independently_pinned_prior_count: int,
           prior_original_sources: list[dict], raw: bytes,
           independent_event_digest: str, original: dict,
           nonce: str, trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_prior_head)
    if (type(prior_original_sources) is not list
            or type(independently_pinned_prior_count) is not int
            or independently_pinned_prior_count != len(prior_original_sources)):
        raise EvidenceRejected("complete independently sourced history required")
    with closing(connect(path, read_only=False)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = _replay(con, independently_pinned_prior_head,
                            independently_pinned_prior_count,
                            prior_original_sources, trusted_archivists)
            seq = prior["entries"] + 1
            if seq > MAX_ENTRIES:
                raise EvidenceRejected("comparison ledger capacity exceeded")
            verified = verify_record(raw, independent_event_digest, original, seq,
                                     independently_pinned_prior_head,
                                     nonce, trusted_archivists)
            con.execute(
                "INSERT INTO attestation_comparisons VALUES (?,?,?,?,?,?)",
                (seq, digest(raw), verified["proof_digest"],
                 verified["archive_pair_digest"], nonce, raw))
            _replay(con, independent_event_digest, seq,
                    [*prior_original_sources, original], trusted_archivists)
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("reused comparison pair, proof, nonce or racing writer") from exc
        except sqlite3.OperationalError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("atomic comparison archive insertion denied") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"status": "LOCAL_ATTESTATION_COMPARISONS_REQUIRE_INDEPENDENT_ANCHOR",
            "entries": seq, "latest_digest": digest(raw),
            "decision": "HOLD", "authorization": "DENY"}
