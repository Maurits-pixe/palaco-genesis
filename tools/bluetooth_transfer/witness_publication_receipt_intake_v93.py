"""PALACO Bluetooth v9.3: receiver-signed exact v9.2 archive intake.

Reference verification only. Every intake first replays the ENTIRE signed v9.2
history with a separately pinned high-water SHA-256, exporter key, and historic
recipient roster. The receiver signs the exact manifest SHA-256 and ordered
inventory digest. Atomic local uniqueness checks deny duplicate nonce, head,
or manifest, including a re-signed archive with a different nonce.

HOLD/DENY always. This is not remote custody, atomic interdevice delivery,
a trusted external pin service, real Bluetooth, or permission to publish.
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
from witness_publication_receipt_archive_v92 import (
    FIELDS as ARCHIVE_FIELDS, event_name, inspect as inspect_archive,
    MAX_EVENT_BYTES, MAX_MANIFEST_BYTES,
)

VERSION = "PALACO-BT-CI-SIGNED-RECEIPT-ARCHIVE-INTAKE-V1"
FIELDS = {"version", "nonce", "latest_digest", "manifest_sha256",
          "inventory_sha256", "count", "exporter_id", "receiver_id",
          "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE received_receipt_archives (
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
    checked = inspect_archive(directory, independently_pinned_head,
                              trusted_exporter, historic_receivers)
    manifest_path = directory / "manifest.json"
    if (manifest_path.is_symlink() or not manifest_path.is_file()
            or manifest_path.stat().st_size > MAX_MANIFEST_BYTES):
        raise EvidenceRejected("signed archive manifest missing or unsafe")
    raw_manifest = manifest_path.read_bytes()
    manifest = strictly_parse(raw_manifest, ARCHIVE_FIELDS)
    if serialize(manifest) != raw_manifest:
        raise EvidenceRejected("noncanonical archive manifest")
    files = []
    for index in range(1, checked["count"] + 1):
        name = event_name(index)
        path = directory / name
        if (path.is_symlink() or not path.is_file()
                or path.stat().st_size > MAX_EVENT_BYTES):
            raise EvidenceRejected("archived receipt file missing or unsafe")
        files.append({"name": name, "sha256": digest(path.read_bytes())})
    if manifest["files"] != files:
        raise EvidenceRejected("archive changed after independent verification")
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
        raise EvidenceRejected("invalid signed archive receipt fields")
    for field in ("latest_digest", "manifest_sha256", "inventory_sha256",
                  "exporter_id"):
        check_hex(proof[field])
    if type(proof["count"]) is not int or not 0 <= proof["count"] <= 32:
        raise EvidenceRejected("invalid receipt archive event count")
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
        raise EvidenceRejected("signed archive receipt not bound to exact export")
    try:
        if type(signed["signature"]) is not str:
            raise ValueError("archive receipt signature not text")
        signature = base64.b64decode(signed["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("archive receipt signature wrong length")
        trusted_receiver.verify(signature, serialize(message))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("signed archive receipt Ed25519 check failed") from exc
    return {"status": "VERIFIED_REFERENCE_SIGNED_ARCHIVE_RECEIPT",
            "nonce": nonce, **proof,
            "receiver_id": public_id(trusted_receiver),
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("archive receipt register already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("archive receipt register missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def record(path: Path, directory: Path, receipt: bytes, nonce: str,
           independently_pinned_head: str,
           trusted_exporter: Ed25519PublicKey,
           historic_receivers: dict[str, Ed25519PublicKey],
           trusted_receiver: Ed25519PublicKey) -> dict:
    verified = verify_receipt(directory, receipt, nonce,
                              independently_pinned_head, trusted_exporter,
                              historic_receivers, trusted_receiver)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute(
                "SELECT 1 FROM received_receipt_archives WHERE "
                "nonce=? OR latest_digest=? OR manifest_sha256=?",
                (nonce, verified["latest_digest"],
                 verified["manifest_sha256"])).fetchone():
                raise EvidenceRejected("duplicate or conflicting archive receipt")
            con.execute(
                "INSERT INTO received_receipt_archives VALUES (?,?,?,?,?,?,?,?,?,?)",
                (nonce, verified["latest_digest"], verified["manifest_sha256"],
                 verified["inventory_sha256"], verified["exporter_id"],
                 verified["receiver_id"], receipt, digest(receipt),
                 "HOLD", "DENY"))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate signed archive receipt registration") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return verified


def inspect_record(path: Path, directory: Path, nonce: str,
                   independently_pinned_head: str,
                   trusted_exporter: Ed25519PublicKey,
                   historic_receivers: dict[str, Ed25519PublicKey],
                   trusted_receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    with closing(connect(path)) as con:
        records = con.execute(
            "SELECT latest_digest,manifest_sha256,inventory_sha256,"
            "exporter_id,receiver_id,receipt,receipt_sha256,decision,authorization "
            "FROM received_receipt_archives WHERE nonce=?", (nonce,)).fetchall()
        if len(records) != 1:
            raise EvidenceRejected("signed archive receipt not found")
        head, manifest, inventory, exporter_id, receiver_id, raw, hashed, status, auth = records[0]
        if (type(raw) is not bytes or digest(raw) != hashed
                or status != "HOLD" or auth != "DENY"):
            raise EvidenceRejected("stored signed archive receipt modified")
        verified = verify_receipt(directory, raw, nonce,
                                  independently_pinned_head, trusted_exporter,
                                  historic_receivers, trusted_receiver)
        if (verified["latest_digest"] != head or
                verified["manifest_sha256"] != manifest or
                verified["inventory_sha256"] != inventory or
                verified["exporter_id"] != exporter_id or
                verified["receiver_id"] != receiver_id):
            raise EvidenceRejected("signed archive receipt register diverges")
        return verified
