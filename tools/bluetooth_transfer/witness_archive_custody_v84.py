"""PALACO Bluetooth v8.4: signed archive custody acknowledgements.

Reference only. Before a receipt is signed, the *entire* v8.3 original archive
is independently replayed with caller-pinned trust roots. A 2-of-3 Ed25519
quorum must agree on identical lineage, manifest and exact-file inventory.
Any contradictory third witness vetoes. Local SQLite CAS denies equivocation
of the same lineage, receipt replay, and archive substitution.

Three local signing keys are NOT independently operated custodians. This
module neither sends data nor changes GO-13 HOLD / authorization DENY.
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
from witness_handoff_lineage_v79 import digest
from witness_complete_archive_v83 import inspect as inspect_archive

VERSION = "PALACO-BT-CI-ARCHIVE-CUSTODY-V1"
FIELDS = {"version", "nonce", "lineage_digest", "manifest_sha256",
          "inventory_sha256", "archive_count", "custodian_id", "decision",
          "authorization", "signature"}
SCHEMA = """
CREATE TABLE custody (
 nonce TEXT PRIMARY KEY,
 lineage_digest TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 inventory_sha256 TEXT NOT NULL,
 receipts BLOB NOT NULL,
 receipts_sha256 TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision='HOLD'),
 authorization TEXT NOT NULL CHECK(authorization='DENY')
);
"""
ROSTER_SIZE = 3
QUORUM = 2
MAX_FILES = 300
MAX_FILE_BYTES = 8192


def inventory(archive: Path, independently_pinned_latest: str,
              archive_signer: Ed25519PublicKey,
              exporters: dict[str, Ed25519PublicKey],
              senders: dict[str, Ed25519PublicKey],
              handoff_receivers: dict[str, Ed25519PublicKey],
              receipt_recipients: dict[str, Ed25519PublicKey]) -> dict:
    verified = inspect_archive(archive, independently_pinned_latest,
                               archive_signer, exporters, senders,
                               handoff_receivers, receipt_recipients)
    files = []
    # Enumerate exact paths and hashes after full archive verification.
    # A separate post-scan signature does not make this a race-free snapshot.
    for path in sorted(archive.rglob("*"), key=lambda p: p.relative_to(archive).as_posix()):
        if path.is_symlink():
            raise EvidenceRejected("symlink inside custody archive")
        if path.is_dir():
            continue
        if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            raise EvidenceRejected("invalid archive custody file")
        files.append({"name": path.relative_to(archive).as_posix(),
                      "sha256": digest(path.read_bytes())})
        if len(files) > MAX_FILES:
            raise EvidenceRejected("archive inventory exceeds reference limit")
    manifest = archive / "archive-manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise EvidenceRejected("archive manifest absent")
    return {"lineage_digest": verified["latest_digest"],
            "manifest_sha256": digest(manifest.read_bytes()),
            "inventory_sha256": digest(serialize({"files": files})),
            "archive_count": verified["count"]}


def body(nonce: str, proof: dict, custodian: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    if type(proof) is not dict or set(proof) != {
            "lineage_digest", "manifest_sha256", "inventory_sha256", "archive_count"}:
        raise EvidenceRejected("incorrect archive receipt proof fields")
    for name in ("lineage_digest", "manifest_sha256", "inventory_sha256"):
        check_hex(proof[name])
    if type(proof["archive_count"]) is not int or not 0 <= proof["archive_count"] <= 8:
        raise EvidenceRejected("invalid archive receipt count")
    return {"version": VERSION, "nonce": nonce, **proof,
            "custodian_id": public_id(custodian),
            "decision": "HOLD", "authorization": "DENY"}


def sign(nonce: str, proof: dict, custodian: Ed25519PrivateKey) -> bytes:
    payload = body(nonce, proof, custodian.public_key())
    return serialize({**payload, "signature": base64.b64encode(
        custodian.sign(serialize(payload))).decode("ascii")})


def verify_quorum(nonce: str, proof: dict, receipts: list[bytes],
                  pinned: dict[str, Ed25519PublicKey]) -> None:
    if (type(pinned) is not dict or len(pinned) != ROSTER_SIZE
            or any(public_id(key) != identity for identity, key in pinned.items())):
        raise EvidenceRejected("independently pinned three-key roster required")
    if type(receipts) is not list or not QUORUM <= len(receipts) <= ROSTER_SIZE:
        raise EvidenceRejected("archive receipt quorum incomplete")
    seen = set()
    for raw in receipts:
        if type(raw) is not bytes:
            raise EvidenceRejected("archive receipt must be bytes")
        doc = strictly_parse(raw, FIELDS)
        identity = doc["custodian_id"]
        if (type(identity) is not str or identity not in pinned
                or identity in seen or serialize(doc) != raw):
            raise EvidenceRejected("untrusted, duplicated or noncanonical custodian")
        expected = body(nonce, proof, pinned[identity])
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("conflicting archive custody acknowledgement")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid archive signature field")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature length")
            pinned[identity].verify(signature, serialize(expected))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("archive receipt signature invalid") from exc
        seen.add(identity)


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("archive custody register target already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=FULL")
        db.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("archive custody register unavailable")
    db = sqlite3.connect(path, timeout=5, isolation_level=None)
    db.execute("PRAGMA journal_mode=DELETE")
    db.execute("PRAGMA synchronous=FULL")
    return db


def record(path: Path, archive: Path, independently_pinned_latest: str,
           archive_signer: Ed25519PublicKey,
           exporters: dict[str, Ed25519PublicKey],
           senders: dict[str, Ed25519PublicKey],
           handoff_receivers: dict[str, Ed25519PublicKey],
           receipt_recipients: dict[str, Ed25519PublicKey],
           nonce: str, receipts: list[bytes],
           pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    proof = inventory(archive, independently_pinned_latest, archive_signer,
                      exporters, senders, handoff_receivers, receipt_recipients)
    verify_quorum(nonce, proof, receipts, pinned_custodians)
    # Canonical order by signing identity; order cannot change the receipt set hash.
    receipts = sorted(receipts,
                      key=lambda raw: strictly_parse(raw, FIELDS)["custodian_id"])
    serialized_receipts = serialize(
        {"receipts": [base64.b64encode(raw).decode("ascii") for raw in receipts]})
    with closing(connect(path)) as db:
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM custody WHERE nonce=? OR lineage_digest=? "
                          "OR manifest_sha256=?",
                          (nonce, proof["lineage_digest"],
                           proof["manifest_sha256"])).fetchone():
                raise EvidenceRejected("replayed or conflicting archive custody")
            db.execute("INSERT INTO custody VALUES (?,?,?,?,?,?,?,?)",
                       (nonce, proof["lineage_digest"], proof["manifest_sha256"],
                        proof["inventory_sha256"], serialized_receipts,
                        digest(serialized_receipts), "HOLD", "DENY"))
            db.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise EvidenceRejected("duplicate archive custody register key") from exc
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
    return {"status": "RECEIVED_REFERENCE_ARCHIVE",
            **proof, "decision": "HOLD", "authorization": "DENY"}


def inspect_record(path: Path, archive: Path, independently_pinned_latest: str,
                   archive_signer: Ed25519PublicKey,
                   exporters: dict[str, Ed25519PublicKey],
                   senders: dict[str, Ed25519PublicKey],
                   handoff_receivers: dict[str, Ed25519PublicKey],
                   receipt_recipients: dict[str, Ed25519PublicKey],
                   nonce: str, pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    proof = inventory(archive, independently_pinned_latest, archive_signer,
                      exporters, senders, handoff_receivers, receipt_recipients)
    with closing(connect(path)) as db:
        rows = db.execute("SELECT lineage_digest,manifest_sha256,inventory_sha256,"
                          "receipts,receipts_sha256,decision,authorization "
                          "FROM custody WHERE nonce=?", (nonce,)).fetchall()
        if len(rows) != 1:
            raise EvidenceRejected("archival receipt missing")
        lineage, manifest, listing, raw, hashed, decision, authority = rows[0]
        if (lineage != proof["lineage_digest"] or
                manifest != proof["manifest_sha256"] or
                listing != proof["inventory_sha256"] or
                type(raw) is not bytes or digest(raw) != hashed or
                decision != "HOLD" or authority != "DENY"):
            raise EvidenceRejected("archival custody evidence mutated")
        encoded = strictly_parse(raw, {"receipts"})
        if serialize(encoded) != raw or type(encoded["receipts"]) is not list:
            raise EvidenceRejected("invalid archived signature envelope")
        try:
            receipts = [base64.b64decode(item, validate=True)
                        for item in encoded["receipts"]]
        except (ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid archive receipt encoding") from exc
        verify_quorum(nonce, proof, receipts, pinned_custodians)
    return {"status": "VERIFIED_REFERENCE_ARCHIVE_CUSTODY",
            **proof, "decision": "HOLD", "authorization": "DENY"}
