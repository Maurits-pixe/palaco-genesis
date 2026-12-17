"""PALACO Bluetooth v10.8: receiver-signed exact v10.7 intake-history export.

Reference-only verification. First independently reconstruct and replay the
ENTIRE v10.7 signed export against a separately retained history high-water
SHA-256, pinned export signer and historical recipient roster. Receiver then
signs the exact manifest SHA-256 and ordered complete-file inventory digest.
Atomic SQLite registration rejects duplicate nonce, history and manifest,
including a newly re-signed archive with a different nonce.

GO-13 HOLD/DENY. No real Bluetooth, durable independent custody, external
checkpoint service, atomic interdevice delivery, or deployment authorization.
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
from witness_publication_archive_receipt_export_v107 import (
    FIELDS as EXPORT_FIELDS, event_name, inspect as inspect_export,
    MAX_EVENT_BYTES, MAX_MANIFEST_BYTES,
)

VERSION = "PALACO-BT-CI-SIGNED-ARCHIVE-RECEIPT-HISTORY-INTAKE-V1"
FIELDS = {"version", "nonce", "latest_digest", "manifest_sha256",
          "inventory_sha256", "count", "exporter_id", "receiver_id",
          "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE received_verified_archive_receipt_history_exports (
 nonce TEXT PRIMARY KEY,
 latest_digest TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 inventory_sha256 TEXT NOT NULL,
 exporter_id TEXT NOT NULL,
 receiver_id TEXT NOT NULL,
 receipt BLOB NOT NULL,
 receipt_sha256 TEXT NOT NULL UNIQUE,
 decision TEXT NOT NULL CHECK(decision='HOLD'),
 authorization TEXT NOT NULL CHECK(authorization='DENY')
);
"""


def evidence(directory: Path, independently_pinned_head: str,
             trusted_exporter: Ed25519PublicKey,
             historic_receivers: dict[str, Ed25519PublicKey]) -> dict:
    checked = inspect_export(directory, independently_pinned_head,
                             trusted_exporter, historic_receivers)
    manifest_path = directory / "manifest.json"
    if (manifest_path.is_symlink() or not manifest_path.is_file()
            or manifest_path.stat().st_size > MAX_MANIFEST_BYTES):
        raise EvidenceRejected("signed intake export manifest missing or unsafe")
    raw_manifest = manifest_path.read_bytes()
    if len(raw_manifest) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("signed intake export manifest exceeds size limit")
    manifest = strictly_parse(raw_manifest, EXPORT_FIELDS)
    if serialize(manifest) != raw_manifest:
        raise EvidenceRejected("noncanonical signed intake export manifest")
    files = []
    for index in range(1, checked["count"] + 1):
        name = event_name(index)
        path = directory / name
        if (path.is_symlink() or not path.is_file()
                or path.stat().st_size > MAX_EVENT_BYTES):
            raise EvidenceRejected("intake event missing, oversized or unsafe")
        raw = path.read_bytes()
        if len(raw) > MAX_EVENT_BYTES:
            raise EvidenceRejected("intake event grew during verification")
        files.append({"name": name, "sha256": digest(raw)})
    if manifest["files"] != files:
        raise EvidenceRejected("intake export changed after independent verification")
    manifest_hash = digest(raw_manifest)
    canonical_inventory = {"manifest_sha256": manifest_hash,
                           "files": files, "count": checked["count"],
                           "latest_digest": checked["latest_digest"]}
    return {"latest_digest": checked["latest_digest"],
            "manifest_sha256": manifest_hash,
            "inventory_sha256": digest(serialize(canonical_inventory)),
            "count": checked["count"],
            "exporter_id": public_id(trusted_exporter)}


def body(nonce: str, proof: dict, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    if type(proof) is not dict or set(proof) != {
            "latest_digest", "manifest_sha256", "inventory_sha256",
            "count", "exporter_id"}:
        raise EvidenceRejected("invalid signed intake export receipt fields")
    for field in ("latest_digest", "manifest_sha256", "inventory_sha256",
                  "exporter_id"):
        check_hex(proof[field])
    if type(proof["count"]) is not int or not 0 <= proof["count"] <= 32:
        raise EvidenceRejected("invalid export intake event count")
    return {"version": VERSION, "nonce": nonce, **proof,
            "receiver_id": public_id(receiver),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(directory: Path, nonce: str, independently_pinned_head: str,
                 trusted_exporter: Ed25519PublicKey,
                 historic_receivers: dict[str, Ed25519PublicKey],
                 receiving_private_key: Ed25519PrivateKey) -> bytes:
    proof = evidence(directory, independently_pinned_head,
                     trusted_exporter, historic_receivers)
    message = body(nonce, proof, receiving_private_key.public_key())
    return serialize({**message, "signature": base64.b64encode(
        receiving_private_key.sign(serialize(message))).decode("ascii")})


def verify_receipt(directory: Path, receipt: bytes, nonce: str,
                   independently_pinned_head: str,
                   trusted_exporter: Ed25519PublicKey,
                   historic_receivers: dict[str, Ed25519PublicKey],
                   trusted_receiver: Ed25519PublicKey) -> dict:
    proof = evidence(directory, independently_pinned_head,
                     trusted_exporter, historic_receivers)
    message = body(nonce, proof, trusted_receiver)
    signed = strictly_parse(receipt, FIELDS)
    if (serialize(signed) != receipt or
            {key: value for key, value in signed.items()
             if key != "signature"} != message):
        raise EvidenceRejected("signed intake receipt mismatches exact export")
    try:
        if type(signed["signature"]) is not str:
            raise ValueError("intake signature must be text")
        signature = base64.b64decode(signed["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("wrong intake Ed25519 signature length")
        trusted_receiver.verify(signature, serialize(message))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("signed intake export receiver signature invalid") from exc
    return {"status": "VERIFIED_REFERENCE_SIGNED_ARCHIVE_RECEIPT_HISTORY_INTAKE",
            "nonce": nonce, **proof, "receiver_id": public_id(trusted_receiver),
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("signed intake receipt register already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("signed intake receipt register unavailable")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def record(path: Path, directory: Path, receipt: bytes, nonce: str,
           independently_pinned_head: str,
           trusted_exporter: Ed25519PublicKey,
           historic_receivers: dict[str, Ed25519PublicKey],
           trusted_receiver: Ed25519PublicKey) -> dict:
    checked = verify_receipt(directory, receipt, nonce,
                             independently_pinned_head, trusted_exporter,
                             historic_receivers, trusted_receiver)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute(
                "SELECT 1 FROM received_verified_archive_receipt_history_exports WHERE "
                "nonce=? OR latest_digest=? OR manifest_sha256=?",
                (nonce, checked["latest_digest"],
                 checked["manifest_sha256"])).fetchone():
                raise EvidenceRejected("repeated or competing intake export")
            con.execute(
                "INSERT INTO received_verified_archive_receipt_history_exports VALUES (?,?,?,?,?,?,?,?,?,?)",
                (nonce, checked["latest_digest"], checked["manifest_sha256"],
                 checked["inventory_sha256"], checked["exporter_id"],
                 checked["receiver_id"], receipt, digest(receipt),
                 "HOLD", "DENY"))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate signed intake export receipt") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return checked


def inspect_record(path: Path, directory: Path, nonce: str,
                   independently_pinned_head: str,
                   trusted_exporter: Ed25519PublicKey,
                   historic_receivers: dict[str, Ed25519PublicKey],
                   trusted_receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    with closing(connect(path)) as con:
        rows = con.execute(
            "SELECT latest_digest,manifest_sha256,inventory_sha256,"
            "exporter_id,receiver_id,receipt,receipt_sha256,decision,authorization "
            "FROM received_verified_archive_receipt_history_exports WHERE nonce=?", (nonce,)).fetchall()
        if len(rows) != 1:
            raise EvidenceRejected("signed intake export receipt not recorded")
        head, manifest, inventory, exporter_id, receiver_id, raw, hashed, status, auth = rows[0]
        if (type(raw) is not bytes or digest(raw) != hashed
                or status != "HOLD" or auth != "DENY"):
            raise EvidenceRejected("saved signed intake export receipt altered")
        checked = verify_receipt(directory, raw, nonce,
                                 independently_pinned_head, trusted_exporter,
                                 historic_receivers, trusted_receiver)
        if (checked["latest_digest"] != head
                or checked["manifest_sha256"] != manifest
                or checked["inventory_sha256"] != inventory
                or checked["exporter_id"] != exporter_id
                or checked["receiver_id"] != receiver_id):
            raise EvidenceRejected("saved intake receipt disagrees with original export")
        return checked
