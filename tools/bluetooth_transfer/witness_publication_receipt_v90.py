"""PALACO Bluetooth v9.0: receiver-signed complete dossier-export intake.

Reference/CI only. The receiver first independently verifies the FULL v8.9
export, with separately pinned historical signing keys and the external
history SHA-256, then signs an exact manifest-byte and complete file inventory
commitment. Atomic SQLite intake denies repeat nonces and repeat history
checkpoints even if a different exporter re-signs a competing manifest.

No actual Bluetooth, independent remote storage, third-party key custody,
cross-system atomic commit or authority to publish. Always GO-13 HOLD/DENY.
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
from witness_publication_export_v89 import (
    FIELDS as EXPORT_FIELDS, event_name, inspect as inspect_export,
)

VERSION = "PALACO-BT-CI-DOSSIER-EXPORT-RECEIPT-V1"
FIELDS = {"version", "nonce", "history_digest", "manifest_sha256",
          "inventory_sha256", "dossier_count", "exporter_id",
          "receiver_id", "decision", "authorization", "signature"}
SCHEMA = """
CREATE TABLE received_dossier_exports (
 nonce TEXT PRIMARY KEY,
 history_digest TEXT NOT NULL UNIQUE,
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
MAX_MANIFEST_SIZE = 8192
MAX_EVENT_SIZE = 8192


def evidence(directory: Path, independently_pinned_history: str,
             base_sequence: int, base_previous: str, base_head: str,
             independent_exporter: Ed25519PublicKey,
             senders: dict[str, Ed25519PublicKey],
             receivers: dict[str, Ed25519PublicKey],
             anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    checked = inspect_export(
        directory, independently_pinned_history, base_sequence,
        base_previous, base_head, independent_exporter, senders,
        receivers, anchor_signers)
    manifest_path = directory / "manifest.json"
    if (manifest_path.is_symlink() or not manifest_path.is_file()
            or manifest_path.stat().st_size > MAX_MANIFEST_SIZE):
        raise EvidenceRejected("signed dossier export manifest absent or too large")
    raw_manifest = manifest_path.read_bytes()
    manifest = strictly_parse(raw_manifest, EXPORT_FIELDS)
    if serialize(manifest) != raw_manifest:
        raise EvidenceRejected("noncanonical signed dossier export manifest")
    files = []
    for sequence in range(1, checked["count"] + 1):
        name = event_name(sequence)
        path = directory / name
        if (path.is_symlink() or not path.is_file()
                or path.stat().st_size > MAX_EVENT_SIZE):
            raise EvidenceRejected("signed dossier export file missing or unsafe")
        files.append({"name": name, "sha256": digest(path.read_bytes())})
    if manifest["files"] != files:
        raise EvidenceRejected("signed dossier inventory differs from actual bytes")
    manifest_hash = digest(raw_manifest)
    canonical_inventory = {"manifest_sha256": manifest_hash,
                           "files": files, "count": checked["count"],
                           "history_digest": checked["latest_digest"]}
    return {"history_digest": checked["latest_digest"],
            "manifest_sha256": manifest_hash,
            "inventory_sha256": digest(serialize(canonical_inventory)),
            "dossier_count": checked["count"],
            "exporter_id": public_id(independent_exporter)}


def body(nonce: str, proof: dict, receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    if type(proof) is not dict or set(proof) != {
            "history_digest", "manifest_sha256", "inventory_sha256",
            "dossier_count", "exporter_id"}:
        raise EvidenceRejected("invalid dossier export receipt proof")
    for field in ("history_digest", "manifest_sha256", "inventory_sha256"):
        check_hex(proof[field])
    if (type(proof["dossier_count"]) is not int
            or not 0 <= proof["dossier_count"] <= 32):
        raise EvidenceRejected("invalid dossier export count")
    if type(proof["exporter_id"]) is not str or len(proof["exporter_id"]) != 64:
        raise EvidenceRejected("invalid dossier export signer identity")
    return {"version": VERSION, "nonce": nonce, **proof,
            "receiver_id": public_id(receiver),
            "decision": "HOLD", "authorization": "DENY"}


def sign_receipt(directory: Path, nonce: str,
                 independently_pinned_history: str,
                 base_sequence: int, base_previous: str, base_head: str,
                 exporter: Ed25519PublicKey,
                 senders: dict[str, Ed25519PublicKey],
                 receivers: dict[str, Ed25519PublicKey],
                 anchor_signers: dict[str, Ed25519PublicKey],
                 receiving_private_key: Ed25519PrivateKey) -> bytes:
    proof = evidence(directory, independently_pinned_history,
                     base_sequence, base_previous, base_head,
                     exporter, senders, receivers, anchor_signers)
    unsigned = body(nonce, proof, receiving_private_key.public_key())
    return serialize({**unsigned, "signature": base64.b64encode(
        receiving_private_key.sign(serialize(unsigned))).decode("ascii")})


def verify_receipt(directory: Path, raw_receipt: bytes, nonce: str,
                   independently_pinned_history: str,
                   base_sequence: int, base_previous: str, base_head: str,
                   exporter: Ed25519PublicKey,
                   senders: dict[str, Ed25519PublicKey],
                   receivers: dict[str, Ed25519PublicKey],
                   anchor_signers: dict[str, Ed25519PublicKey],
                   independent_receiver: Ed25519PublicKey) -> dict:
    proof = evidence(directory, independently_pinned_history,
                     base_sequence, base_previous, base_head,
                     exporter, senders, receivers, anchor_signers)
    expected = body(nonce, proof, independent_receiver)
    document = strictly_parse(raw_receipt, FIELDS)
    if (serialize(document) != raw_receipt or
            {key: value for key, value in document.items()
             if key != "signature"} != expected):
        raise EvidenceRejected("receiver receipt not bound to exact export")
    try:
        if type(document["signature"]) is not str:
            raise ValueError("invalid signature type")
        raw_signature = base64.b64decode(document["signature"], validate=True)
        if len(raw_signature) != 64:
            raise ValueError("invalid Ed25519 signature length")
        independent_receiver.verify(raw_signature, serialize(expected))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("dossier export receiver signature rejected") from exc
    return {"status": "VERIFIED_REFERENCE_DOSSIER_RECEIPT",
            "nonce": nonce, **proof,
            "receiver_id": public_id(independent_receiver),
            "decision": "HOLD", "authorization": "DENY"}


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("dossier receipt register already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("dossier receipt register missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def record(path: Path, directory: Path, raw_receipt: bytes, nonce: str,
           independently_pinned_history: str,
           base_sequence: int, base_previous: str, base_head: str,
           exporter: Ed25519PublicKey,
           senders: dict[str, Ed25519PublicKey],
           receivers: dict[str, Ed25519PublicKey],
           anchor_signers: dict[str, Ed25519PublicKey],
           independent_receiver: Ed25519PublicKey) -> dict:
    verified = verify_receipt(
        directory, raw_receipt, nonce, independently_pinned_history,
        base_sequence, base_previous, base_head, exporter, senders,
        receivers, anchor_signers, independent_receiver)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute(
                "SELECT 1 FROM received_dossier_exports WHERE "
                "nonce=? OR history_digest=? OR manifest_sha256=?",
                (nonce, verified["history_digest"],
                 verified["manifest_sha256"])).fetchone():
                raise EvidenceRejected("duplicate or competing dossier export intake")
            con.execute(
                "INSERT INTO received_dossier_exports VALUES (?,?,?,?,?,?,?,?,?,?)",
                (nonce, verified["history_digest"], verified["manifest_sha256"],
                 verified["inventory_sha256"], verified["exporter_id"],
                 verified["receiver_id"], raw_receipt, digest(raw_receipt),
                 "HOLD", "DENY"))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate dossier export receipt") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return verified


def inspect_record(path: Path, directory: Path, nonce: str,
                   independently_pinned_history: str,
                   base_sequence: int, base_previous: str, base_head: str,
                   exporter: Ed25519PublicKey,
                   senders: dict[str, Ed25519PublicKey],
                   receivers: dict[str, Ed25519PublicKey],
                   anchor_signers: dict[str, Ed25519PublicKey],
                   independent_receiver: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    with closing(connect(path)) as con:
        rows = con.execute(
            "SELECT history_digest,manifest_sha256,inventory_sha256,"
            "exporter_id,receiver_id,receipt,receipt_sha256,decision,authorization "
            "FROM received_dossier_exports WHERE nonce=?", (nonce,)).fetchall()
        if len(rows) != 1:
            raise EvidenceRejected("dossier export receipt not recorded")
        history, manifest, inventory, exporter_id, receiver_id, raw, hashed, decision, auth = rows[0]
        if (type(raw) is not bytes or digest(raw) != hashed
                or decision != "HOLD" or auth != "DENY"):
            raise EvidenceRejected("stored dossier export receipt mutated")
        verified = verify_receipt(
            directory, raw, nonce, independently_pinned_history,
            base_sequence, base_previous, base_head, exporter, senders,
            receivers, anchor_signers, independent_receiver)
        if (verified["history_digest"] != history or
                verified["manifest_sha256"] != manifest or
                verified["inventory_sha256"] != inventory or
                verified["exporter_id"] != exporter_id or
                verified["receiver_id"] != receiver_id):
            raise EvidenceRejected("stored dossier export receipt metadata diverged")
        return verified
