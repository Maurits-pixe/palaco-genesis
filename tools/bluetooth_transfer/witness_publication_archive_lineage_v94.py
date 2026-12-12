"""PALACO Bluetooth v9.4: hash-linked signed archive intake history.

Append independently rechecks a complete v9.2 archive and the exact v9.3
receiver-signed receipt. Every history replay validates each historic Ed25519
receiver signature and all predecessor hashes against a separately retained
high-water SHA-256 and pinned recipient signing keys.

Historic replay DOES NOT establish continued availability of the underlying
v9.2 archive bytes: signed receipts alone cannot establish remote custody.
There is no BLE I/O, independent checkpoint service, production authorization
or release. All decisions remain GO-13 HOLD/DENY.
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
from witness_publication_receipt_intake_v93 import (
    FIELDS as RECEIPT_FIELDS, body as receipt_body,
    connect as intake_connect, inspect_record as inspect_intake,
)

VERSION = "PALACO-BT-CI-SIGNED-ARCHIVE-INTAKE-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "latest_digest", "manifest_sha256", "inventory_sha256",
          "count", "exporter_id", "receiver_id", "receipt_b64",
          "decision", "authorization"}
SCHEMA = """
CREATE TABLE received_archive_lineage (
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
        raise EvidenceRejected("signed archive intake lineage already exists")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("signed archive intake lineage unavailable")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _check_signature(event: dict,
                     pinned_receivers: dict[str, Ed25519PublicKey]) -> None:
    identity = event["receiver_id"]
    if type(identity) is not str or identity not in pinned_receivers:
        raise EvidenceRejected("untrusted historic archive receiver")
    key = pinned_receivers[identity]
    encoded = event["receipt_b64"]
    if type(encoded) is not str:
        raise EvidenceRejected("historical signed archive receipt encoding invalid")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("malformed historic archive receipt base64") from exc
    if not raw or len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("historic archive receipt exceeds size limit")
    signed = strictly_parse(raw, RECEIPT_FIELDS)
    if serialize(signed) != raw:
        raise EvidenceRejected("noncanonical historical archive receipt")
    proof = {field: event[field] for field in (
        "latest_digest", "manifest_sha256", "inventory_sha256",
        "count", "exporter_id")}
    unsigned = receipt_body(event["nonce"], proof, key)
    if {field: value for field, value in signed.items()
            if field != "signature"} != unsigned:
        raise EvidenceRejected("historic archive receipt claims different evidence")
    try:
        if type(signed["signature"]) is not str:
            raise ValueError("nontext Ed25519 signature")
        signature = base64.b64decode(signed["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature length")
        key.verify(signature, serialize(unsigned))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("historic archive receipt Ed25519 signature rejected") from exc


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if (type(pinned_receivers) is not dict or not pinned_receivers
            or any(public_id(key) != identity
                   for identity, key in pinned_receivers.items())):
        raise EvidenceRejected("invalid independent archive receiver trust roster")
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,latest_digest,manifest_sha256,"
        "payload,event_digest FROM received_archive_lineage ORDER BY sequence"
    ).fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("signed archive intake lineage capacity exceeded")
    prior = ZERO
    seen_nonce: set[str] = set()
    seen_history: set[str] = set()
    seen_manifest: set[str] = set()
    for expected, (ordinal, predecessor, nonce, latest, manifest,
                   raw, event_hash) in enumerate(rows, 1):
        if (type(ordinal) is not int or ordinal != expected
                or predecessor != prior or type(raw) is not bytes
                or len(raw) > MAX_EVENT_BYTES or digest(raw) != event_hash):
            raise EvidenceRejected("missing, reordered or mutated archive receipt event")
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
            raise EvidenceRejected("signed archive receipt history metadata changed")
        for field in ("nonce", "latest_digest", "manifest_sha256",
                      "inventory_sha256", "exporter_id"):
            check_hex(event[field])
        check_hex(event_hash)
        if (nonce in seen_nonce or latest in seen_history
                or manifest in seen_manifest):
            raise EvidenceRejected("archive intake nonce or history has been replayed")
        _check_signature(event, pinned_receivers)
        seen_nonce.add(nonce)
        seen_history.add(latest)
        seen_manifest.add(manifest)
        prior = event_hash
    if prior != independently_pinned_head:
        raise EvidenceRejected("external archive intake history head differs (rollback/fork)")
    return {"sequence": len(rows), "latest_digest": prior,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            pinned_receivers: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, pinned_receivers)
        con.execute("COMMIT")
        return result


def append(path: Path, intake_register: Path, archive: Path,
           nonce: str, independently_pinned_archive_history: str,
           independently_pinned_expected_head: str,
           exporter: Ed25519PublicKey,
           historic_receivers: dict[str, Ed25519PublicKey],
           recipient: Ed25519PublicKey,
           pinned_intake_receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(independently_pinned_archive_history)
    checked = inspect_intake(
        intake_register, archive, nonce, independently_pinned_archive_history,
        exporter, historic_receivers, recipient)
    with closing(intake_connect(intake_register)) as source:
        source.execute("BEGIN")
        row = source.execute(
            "SELECT receipt FROM received_receipt_archives "
            "WHERE nonce=? AND latest_digest=?",
            (nonce, independently_pinned_archive_history)).fetchone()
        if row is None or type(row[0]) is not bytes:
            raise EvidenceRejected("signed archive source receipt missing")
        receipt = row[0]
        source.execute("COMMIT")
    identity = public_id(recipient)
    if (identity not in pinned_intake_receivers or
            public_id(pinned_intake_receivers[identity]) != identity):
        raise EvidenceRejected("intake recipient not pinned independently")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_expected_head,
                           pinned_intake_receivers)
            if prior["sequence"] >= MAX_EVENTS:
                raise EvidenceRejected("archive intake history full")
            event = {"version": VERSION, "sequence": prior["sequence"] + 1,
                     "previous_digest": prior["latest_digest"],
                     "nonce": nonce, "latest_digest": checked["latest_digest"],
                     "manifest_sha256": checked["manifest_sha256"],
                     "inventory_sha256": checked["inventory_sha256"],
                     "count": checked["count"], "exporter_id": checked["exporter_id"],
                     "receiver_id": identity,
                     "receipt_b64": base64.b64encode(receipt).decode("ascii"),
                     "decision": "HOLD", "authorization": "DENY"}
            _check_signature(event, pinned_intake_receivers)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("archive intake history record too large")
            event_hash = digest(raw)
            con.execute(
                "INSERT INTO received_archive_lineage VALUES (?,?,?,?,?,?,?)",
                (event["sequence"], prior["latest_digest"], nonce,
                 checked["latest_digest"], checked["manifest_sha256"],
                 raw, event_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("conflicting archive intake history") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"sequence": event["sequence"], "latest_digest": event_hash,
            "decision": "HOLD", "authorization": "DENY"}
