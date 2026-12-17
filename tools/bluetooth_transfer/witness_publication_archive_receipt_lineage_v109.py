"""PALACO Bluetooth v10.9: signed v10.8 export-receipt lineage.

A create-once SHA-256 chain preserves every original Ed25519 v10.8 receiving
signature and exact receipt bytes. Historical replay validates all signatures,
ordered predecessor links and uniqueness against an independently retained
high-water SHA-256 and independently pinned recipient signing keys.

Append first verifies the live v10.7 archive export and v10.8 intake receipt,
then verifies the full existing history inside a SQLite BEGIN IMMEDIATE
transaction before extending it. This is local evidence only, not remote
custody, independent high-water storage or an interdevice atomic transfer.
GO-13 HOLD/DENY always; no merge or deployment.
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
from witness_publication_archive_receipt_intake_v108 import (
    FIELDS as RECEIPT_FIELDS, body as receipt_body,
    connect as source_connect, inspect_record as inspect_source,
)

VERSION = "PALACO-BT-CI-SIGNED-ARCHIVE-RECEIPT-INTAKE-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "latest_digest", "manifest_sha256", "inventory_sha256", "count",
          "exporter_id", "receiver_id", "receipt_b64",
          "decision", "authorization"}
SCHEMA = """
CREATE TABLE received_verified_archive_receipt_intake_lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 previous_digest TEXT NOT NULL,
 nonce TEXT NOT NULL UNIQUE,
 latest_digest TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""
MAX_EVENTS = 10000
MAX_RECEIPT_BYTES = 8192
MAX_EVENT_BYTES = 16384


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("signed intake export history already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("signed intake export history unavailable or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _verify_original_receipt(event: dict,
                             trusted_receivers: dict[str, Ed25519PublicKey]) -> None:
    identity = event["receiver_id"]
    if type(identity) is not str or identity not in trusted_receivers:
        raise EvidenceRejected("unknown historical intake export recipient")
    key = trusted_receivers[identity]
    encoded = event["receipt_b64"]
    if type(encoded) is not str:
        raise EvidenceRejected("invalid historical intake receipt encoding")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid historical intake receipt base64") from exc
    if not raw or len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("historical signed intake receipt outside size bound")
    signed = strictly_parse(raw, RECEIPT_FIELDS)
    if serialize(signed) != raw:
        raise EvidenceRejected("noncanonical historical intake receipt")
    proof = {field: event[field] for field in (
        "latest_digest", "manifest_sha256", "inventory_sha256", "count", "exporter_id")}
    unsigned = receipt_body(event["nonce"], proof, key)
    if {field: value for field, value in signed.items()
            if field != "signature"} != unsigned:
        raise EvidenceRejected("historical intake receipt bound to different export")
    try:
        if type(signed["signature"]) is not str:
            raise ValueError("nontext receiver signature")
        signature = base64.b64decode(signed["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("wrong Ed25519 signature length")
        key.verify(signature, serialize(unsigned))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("historical intake receipt signature invalid") from exc


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           trusted_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if (type(trusted_receivers) is not dict or not trusted_receivers
            or any(public_id(key) != identity
                   for identity, key in trusted_receivers.items())):
        raise EvidenceRejected("independent recipient key roster invalid")
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,latest_digest,manifest_sha256,"
        "payload,event_digest FROM received_verified_archive_receipt_intake_lineage ORDER BY sequence"
    ).fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("signed intake receipt lineage capacity exceeded")
    prior = ZERO
    used_nonces: set[str] = set()
    used_heads: set[str] = set()
    used_manifests: set[str] = set()
    for expected, (ordinal, predecessor, nonce, latest, manifest,
                   raw, event_hash) in enumerate(rows, 1):
        if (type(ordinal) is not int or ordinal != expected
                or predecessor != prior or type(raw) is not bytes
                or not raw or len(raw) > MAX_EVENT_BYTES
                or digest(raw) != event_hash):
            raise EvidenceRejected("missing, reordered or modified intake export event")
        event = strictly_parse(raw, FIELDS)
        if (serialize(event) != raw or event["version"] != VERSION
                or type(event["sequence"]) is not int
                or event["sequence"] != expected
                or event["previous_digest"] != prior
                or event["nonce"] != nonce
                or event["latest_digest"] != latest
                or event["manifest_sha256"] != manifest
                or event["decision"] != "HOLD"
                or event["authorization"] != "DENY"):
            raise EvidenceRejected("noncanonical or misbound intake receipt event")
        for field in ("nonce", "latest_digest", "manifest_sha256",
                      "inventory_sha256", "exporter_id"):
            check_hex(event[field])
        check_hex(event_hash)
        if (nonce in used_nonces or latest in used_heads
                or manifest in used_manifests):
            raise EvidenceRejected("replayed or conflicting intake export event")
        _verify_original_receipt(event, trusted_receivers)
        used_nonces.add(nonce)
        used_heads.add(latest)
        used_manifests.add(manifest)
        prior = event_hash
    if prior != independently_pinned_head:
        raise EvidenceRejected("independent intake export journal pin mismatch")
    return {"sequence": len(rows), "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            trusted_receivers: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, trusted_receivers)
        con.execute("COMMIT")
        return result


def append(path: Path, source_register: Path, export: Path, nonce: str,
           independently_pinned_export_head: str,
           independently_pinned_expected_history_head: str,
           trusted_exporter: Ed25519PublicKey,
           historic_receivers: dict[str, Ed25519PublicKey],
           recipient: Ed25519PublicKey,
           independently_pinned_recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(independently_pinned_export_head)
    checked = inspect_source(
        source_register, export, nonce, independently_pinned_export_head,
        trusted_exporter, historic_receivers, recipient)
    with closing(source_connect(source_register)) as source:
        source.execute("BEGIN")
        row = source.execute(
            "SELECT receipt FROM received_verified_archive_receipt_history_exports WHERE "
            "nonce=? AND latest_digest=?",
            (nonce, independently_pinned_export_head)).fetchone()
        if row is None or type(row[0]) is not bytes:
            raise EvidenceRejected("original signed export receipt missing")
        signed_receipt = row[0]
        source.execute("COMMIT")
    identity = public_id(recipient)
    if (identity not in independently_pinned_recipients
            or public_id(independently_pinned_recipients[identity]) != identity):
        raise EvidenceRejected("recipient missing from trusted independent roster")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_expected_history_head,
                           independently_pinned_recipients)
            if prior["sequence"] >= MAX_EVENTS:
                raise EvidenceRejected("intake export receipt journal capacity reached")
            event = {
                "version": VERSION, "sequence": prior["sequence"] + 1,
                "previous_digest": prior["latest_digest"],
                "nonce": nonce, "latest_digest": checked["latest_digest"],
                "manifest_sha256": checked["manifest_sha256"],
                "inventory_sha256": checked["inventory_sha256"],
                "count": checked["count"], "exporter_id": checked["exporter_id"],
                "receiver_id": identity,
                "receipt_b64": base64.b64encode(signed_receipt).decode("ascii"),
                "decision": "HOLD", "authorization": "DENY"}
            _verify_original_receipt(event, independently_pinned_recipients)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("intake export journal event exceeds limit")
            event_hash = digest(raw)
            con.execute(
                "INSERT INTO received_verified_archive_receipt_intake_lineage VALUES (?,?,?,?,?,?,?)",
                (event["sequence"], prior["latest_digest"], nonce,
                 checked["latest_digest"], checked["manifest_sha256"],
                 raw, event_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting intake export history") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"sequence": event["sequence"], "latest_digest": event_hash,
            "decision": "HOLD", "authorization": "DENY"}
