"""PALACO Bluetooth v9.1: complete signed export-receipt history.

A create-once SHA-256 chain stores the exact v9.0 receiver-signed receipts.
Every replay validates all historical receiver signatures against a caller-
pinned recipient roster. An independently retained history-head digest is
mandatory to detect missing records, rollback and competing histories.

Append first independently verifies the current COMPLETE v8.9 export and
v9.0 intake register. That live file check is NOT repeated for past exports
because this journal stores signed receipt bytes, not original dossier files.
No actual Bluetooth, off-device custody or release authority. GO-13 HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_receipt_v90 import (
    FIELDS as RECEIPT_FIELDS, body as receipt_body,
    connect as connect_receipts, inspect_record,
)

VERSION = "PALACO-BT-CI-DOSSIER-EXPORT-RECEIPT-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "history_digest", "manifest_sha256", "inventory_sha256",
          "dossier_count", "exporter_id", "receiver_id",
          "receipt_b64", "decision", "authorization"}
SCHEMA = """
CREATE TABLE received_export_lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 previous_digest TEXT NOT NULL,
 nonce TEXT NOT NULL UNIQUE,
 history_digest TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""
MAX_EVENTS = 10000
MAX_RECEIPT_BYTES = 8192
MAX_EVENT_BYTES = 16384


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("signed export receipt lineage missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.is_symlink() or path.exists() or not path.parent.is_dir():
        raise EvidenceRejected("signed export receipt lineage already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def _historical_signature(doc: dict,
                          pinned_receivers: dict[str, Ed25519PublicKey]) -> None:
    identity = doc["receiver_id"]
    if type(identity) is not str or identity not in pinned_receivers:
        raise EvidenceRejected("unknown historical export receipt receiver")
    key = pinned_receivers[identity]
    if type(doc["receipt_b64"]) is not str:
        raise EvidenceRejected("missing historical receipt bytes")
    try:
        raw = base64.b64decode(doc["receipt_b64"], validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid historical receipt base64") from exc
    if not raw or len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("historical signed receipt exceeds limit")
    signed = strictly_parse(raw, RECEIPT_FIELDS)
    if serialize(signed) != raw:
        raise EvidenceRejected("historical receipt is noncanonical")
    proof = {field: doc[field] for field in (
        "history_digest", "manifest_sha256", "inventory_sha256",
        "dossier_count", "exporter_id")}
    unsigned = receipt_body(doc["nonce"], proof, key)
    if {k: v for k, v in signed.items() if k != "signature"} != unsigned:
        raise EvidenceRejected("historical receiver signed different export evidence")
    try:
        if type(signed["signature"]) is not str:
            raise ValueError("receiver signature type invalid")
        signature = base64.b64decode(signed["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("receiver signature length invalid")
        key.verify(signature, serialize(unsigned))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("historical recipient Ed25519 signature invalid") from exc


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if (type(pinned_receivers) is not dict or not pinned_receivers
            or any(public_id(key) != identity
                   for identity, key in pinned_receivers.items())):
        raise EvidenceRejected("invalid independent receiver identity roster")
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,history_digest,"
        "manifest_sha256,payload,event_digest "
        "FROM received_export_lineage ORDER BY sequence").fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("export receipt history capacity exceeded")
    previous = ZERO
    used_nonces: set[str] = set()
    used_histories: set[str] = set()
    used_manifests: set[str] = set()
    for expected, (ordinal, predecessor, nonce, history, manifest,
                   raw, event_hash) in enumerate(rows, 1):
        if (type(ordinal) is not int or ordinal != expected
                or predecessor != previous or type(raw) is not bytes
                or len(raw) > MAX_EVENT_BYTES or digest(raw) != event_hash):
            raise EvidenceRejected("missing, reordered or modified export receipt")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw or (
            doc["version"] != VERSION or
            type(doc["sequence"]) is not int or doc["sequence"] != expected or
            doc["previous_digest"] != previous or doc["nonce"] != nonce or
            doc["history_digest"] != history or
            doc["manifest_sha256"] != manifest or
            doc["decision"] != "HOLD" or doc["authorization"] != "DENY"
        ):
            raise EvidenceRejected("invalid signed export receipt event metadata")
        for field in ("nonce", "history_digest",
                      "manifest_sha256", "inventory_sha256"):
            check_hex(doc[field])
        check_hex(event_hash)
        if nonce in used_nonces or history in used_histories or manifest in used_manifests:
            raise EvidenceRejected("replayed or conflicting historical export receipt")
        _historical_signature(doc, pinned_receivers)
        used_nonces.add(nonce)
        used_histories.add(history)
        used_manifests.add(manifest)
        previous = event_hash
    if previous != independently_pinned_head:
        raise EvidenceRejected("external receipt history anchor differs (rollback/fork)")
    return {"sequence": len(rows), "latest_digest": previous,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, pinned_receivers)
        con.execute("COMMIT")
        return result


def append(path: Path, source_register: Path, export: Path,
           nonce: str, independently_pinned_export_history: str,
           independently_pinned_expected_head: str,
           base_sequence: int, base_previous: str, base_head: str,
           exporter: Ed25519PublicKey,
           senders: dict[str, Ed25519PublicKey],
           historical_dossier_receivers: dict[str, Ed25519PublicKey],
           anchor_signers: dict[str, Ed25519PublicKey],
           receiving_key: Ed25519PublicKey,
           pinned_receipt_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(independently_pinned_export_history)
    verified = inspect_record(
        source_register, export, nonce, independently_pinned_export_history,
        base_sequence, base_previous, base_head, exporter, senders,
        historical_dossier_receivers, anchor_signers, receiving_key)
    with closing(connect_receipts(source_register)) as source:
        source.execute("BEGIN")
        row = source.execute(
            "SELECT receipt FROM received_dossier_exports "
            "WHERE nonce=? AND history_digest=?",
            (nonce, independently_pinned_export_history)).fetchone()
        if row is None or type(row[0]) is not bytes:
            raise EvidenceRejected("signed source receipt missing")
        receipt = row[0]
        source.execute("COMMIT")
    identity = public_id(receiving_key)
    if identity not in pinned_receipt_receivers:
        raise EvidenceRejected("recipient missing from independently pinned roster")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_expected_head,
                           pinned_receipt_receivers)
            if prior["sequence"] >= MAX_EVENTS:
                raise EvidenceRejected("signed receipt history at capacity")
            event = {"version": VERSION, "sequence": prior["sequence"] + 1,
                     "previous_digest": prior["latest_digest"],
                     "nonce": nonce, "history_digest": verified["history_digest"],
                     "manifest_sha256": verified["manifest_sha256"],
                     "inventory_sha256": verified["inventory_sha256"],
                     "dossier_count": verified["dossier_count"],
                     "exporter_id": verified["exporter_id"],
                     "receiver_id": identity,
                     "receipt_b64": base64.b64encode(receipt).decode("ascii"),
                     "decision": "HOLD", "authorization": "DENY"}
            _historical_signature(event, pinned_receipt_receivers)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("signed receipt history event too large")
            event_hash = digest(raw)
            con.execute(
                "INSERT INTO received_export_lineage VALUES (?,?,?,?,?,?,?)",
                (event["sequence"], prior["latest_digest"], nonce,
                 verified["history_digest"], verified["manifest_sha256"],
                 raw, event_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting historical export receipt") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"sequence": event["sequence"], "latest_digest": event_hash,
            "decision": "HOLD", "authorization": "DENY"}
