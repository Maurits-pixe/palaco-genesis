"""PALACO Bluetooth v8.1: signed full-bundle receiver receipt and replay gate.

Receiver signs the verified v8.0 manifest bytes AND a canonical inventory
digest of all file names and byte hashes. The receiver's signing key and the
latest lineage digest are pinned separately by its caller. An SQLite local
receipt register rejects repeated nonces, manifest hashes, and target heads.
Nothing grants permission to execute, publish, install, or release.
"""
from __future__ import annotations

import base64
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
from witness_manifest_v80 import inspect_bundle, FIELDS as MANIFEST_FIELDS

VERSION = "PALACO-BT-CI-FULL-BUNDLE-RECEIPT-V1"
FIELDS = {"version", "nonce", "manifest_sha256", "inventory_sha256",
          "latest_digest", "count", "receiver_id", "decision",
          "authorization", "signature"}
SCHEMA = """
CREATE TABLE receipts (
 nonce TEXT PRIMARY KEY,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 latest_digest TEXT NOT NULL UNIQUE,
 inventory_sha256 TEXT NOT NULL,
 receipt BLOB NOT NULL,
 receipt_sha256 TEXT NOT NULL UNIQUE,
 decision TEXT NOT NULL CHECK(decision='HOLD'),
 authorization TEXT NOT NULL CHECK(authorization='DENY')
);
"""


def evidence(bundle: Path, latest: str, exporter: Ed25519PublicKey,
             senders: dict[str, Ed25519PublicKey],
             receivers: dict[str, Ed25519PublicKey]) -> dict:
    result = inspect_bundle(bundle, latest, exporter, senders, receivers)
    manifest_path = bundle / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise EvidenceRejected("missing signed transfer manifest")
    raw = manifest_path.read_bytes()
    manifest = strictly_parse(raw, MANIFEST_FIELDS)
    if serialize(manifest) != raw:
        raise EvidenceRejected("manifest bytes are not canonical")
    # Include every exact inventory item, in manifest order. Never infer the
    # inventory from filenames alone or from a partial local directory scan.
    inventory = {"manifest_sha256": digest(raw), "files": manifest["files"],
                 "count": result["count"], "latest_digest": result["latest_digest"]}
    return {"manifest_sha256": digest(raw),
            "inventory_sha256": digest(serialize(inventory)),
            "latest_digest": result["latest_digest"], "count": result["count"]}


def body(nonce: str, proof: dict, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    if type(proof) is not dict or set(proof) != {
            "manifest_sha256", "inventory_sha256", "latest_digest", "count"}:
        raise EvidenceRejected("invalid receipt evidence shape")
    for field in ("manifest_sha256", "inventory_sha256", "latest_digest"):
        check_hex(proof[field])
    if type(proof["count"]) is not int or not 0 <= proof["count"] <= 32:
        raise EvidenceRejected("invalid receipt entry count")
    return {"version": VERSION, "nonce": nonce, **proof,
            "receiver_id": public_id(receiver),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(bundle: Path, nonce: str, latest: str,
                 exporter: Ed25519PublicKey,
                 senders: dict[str, Ed25519PublicKey],
                 receivers: dict[str, Ed25519PublicKey],
                 recipient: Ed25519PrivateKey) -> bytes:
    proof = evidence(bundle, latest, exporter, senders, receivers)
    payload = body(nonce, proof, recipient.public_key())
    return serialize({**payload, "signature": base64.b64encode(
        recipient.sign(serialize(payload))).decode("ascii")})


def verify_receipt(bundle: Path, receipt: bytes, nonce: str, latest: str,
                   exporter: Ed25519PublicKey,
                   senders: dict[str, Ed25519PublicKey],
                   receivers: dict[str, Ed25519PublicKey],
                   independently_pinned_recipient: Ed25519PublicKey) -> dict:
    proof = evidence(bundle, latest, exporter, senders, receivers)
    expected = body(nonce, proof, independently_pinned_recipient)
    doc = strictly_parse(receipt, FIELDS)
    if serialize(doc) != receipt:
        raise EvidenceRejected("noncanonical receiver receipt")
    if {key: value for key, value in doc.items() if key != "signature"} != expected:
        raise EvidenceRejected("receipt bound to different evidence or recipient")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("invalid signature type")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature size")
        independently_pinned_recipient.verify(signature, serialize(expected))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise EvidenceRejected("receiver signature invalid") from exc
    return {"status": "VERIFIED_REFERENCE_RECEIPT", "nonce": nonce, **proof,
            "receiver_id": public_id(independently_pinned_recipient),
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("receipt register already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as connection:
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("receipt register unavailable or unsafe")
    connection = sqlite3.connect(path, isolation_level=None, timeout=5)
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    return connection


def record(path: Path, bundle: Path, receipt: bytes, nonce: str, latest: str,
           exporter: Ed25519PublicKey,
           senders: dict[str, Ed25519PublicKey],
           receivers: dict[str, Ed25519PublicKey],
           independently_pinned_recipient: Ed25519PublicKey) -> dict:
    verified = verify_receipt(bundle, receipt, nonce, latest, exporter,
                              senders, receivers, independently_pinned_recipient)
    with closing(connect(path)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM receipts WHERE nonce=? OR manifest_sha256=? "
                "OR latest_digest=?",
                (nonce, verified["manifest_sha256"], latest)
            ).fetchone() is not None:
                raise EvidenceRejected("replayed or competing bundle receipt")
            connection.execute(
                "INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?)",
                (nonce, verified["manifest_sha256"], latest,
                 verified["inventory_sha256"], receipt, digest(receipt),
                 "HOLD", "DENY"))
            connection.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise EvidenceRejected("duplicate receiver receipt") from exc
        except Exception:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
    return verified


def inspect_record(path: Path, bundle: Path, nonce: str, latest: str,
                   exporter: Ed25519PublicKey,
                   senders: dict[str, Ed25519PublicKey],
                   receivers: dict[str, Ed25519PublicKey],
                   independently_pinned_recipient: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    check_hex(latest)
    with closing(connect(path)) as connection:
        rows = connection.execute(
            "SELECT manifest_sha256,inventory_sha256,receipt,receipt_sha256,"
            "decision,authorization FROM receipts WHERE nonce=? AND latest_digest=?",
            (nonce, latest)).fetchall()
        if len(rows) != 1:
            raise EvidenceRejected("receipt not recorded for anchored lineage")
        manifest_hash, inventory_hash, raw, recorded_hash, decision, authorization = rows[0]
        if (type(raw) is not bytes or digest(raw) != recorded_hash
                or decision != "HOLD" or authorization != "DENY"):
            raise EvidenceRejected("stored receipt modified")
        verified = verify_receipt(bundle, raw, nonce, latest, exporter,
                                  senders, receivers, independently_pinned_recipient)
        if (manifest_hash != verified["manifest_sha256"] or
                inventory_hash != verified["inventory_sha256"]):
            raise EvidenceRejected("stored inventory diverged")
        return verified
