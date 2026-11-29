"""PALACO Bluetooth v8.2: locally durable full receiver-receipt lineage.

All historical v8.1 Ed25519 receiver signatures are reverified against caller-
pinned keys, with exact binding to nonce, manifest bytes hash, signed inventory
hash and lineage head. Caller independently retains current journal digest.
Append revalidates the source bundle, then commits atomically locally.
NOT an external anchor publisher, archive of original bundles, independent
custody, actual Bluetooth, or authorization. Always GO-13 HOLD / DENY.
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
from witness_handoff_lineage_v79 import digest, ZERO
from witness_bundle_receipt_v81 import (
    FIELDS as RECEIPT_FIELDS, body as receipt_body,
    connect as connect_receipts, inspect_record,
)

VERSION = "PALACO-BT-CI-RECEIVER-LINEAGE-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "manifest_sha256", "inventory_sha256", "latest_digest",
          "receiver_id", "receipt_b64", "decision", "authorization"}
SCHEMA = """
CREATE TABLE receipt_lineage (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 previous_digest TEXT NOT NULL,
 nonce TEXT NOT NULL UNIQUE,
 manifest_sha256 TEXT NOT NULL UNIQUE,
 latest_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 event_digest TEXT NOT NULL UNIQUE
);
"""


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("receipt lineage missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("receipt lineage target exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def _receipt_from_event(doc: dict, pinned: dict[str, Ed25519PublicKey]) -> None:
    identity = doc["receiver_id"]
    if type(identity) is not str or identity not in pinned:
        raise EvidenceRejected("untrusted receipt recipient")
    if type(doc["receipt_b64"]) is not str:
        raise EvidenceRejected("receipt encoding missing")
    try:
        raw = base64.b64decode(doc["receipt_b64"], validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("receipt encoding invalid") from exc
    parsed = strictly_parse(raw, RECEIPT_FIELDS)
    if serialize(parsed) != raw:
        raise EvidenceRejected("noncanonical historical receipt")
    proof = {key: doc[key] for key in
             ("manifest_sha256", "inventory_sha256", "latest_digest")}
    proof["count"] = parsed["count"]
    expected = receipt_body(doc["nonce"], proof, pinned[identity])
    if {k: v for k, v in parsed.items() if k != "signature"} != expected:
        raise EvidenceRejected("historical receipt proof binding changed")
    try:
        sig = parsed["signature"]
        if type(sig) is not str:
            raise ValueError("invalid signature field")
        signature = base64.b64decode(sig, validate=True)
        if len(signature) != 64:
            raise ValueError("signature length invalid")
        pinned[identity].verify(signature, serialize(expected))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("historical receipt signature rejected") from exc


def replay(con: sqlite3.Connection, pinned_head: str,
           pinned_recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(pinned_head)
    if (type(pinned_recipients) is not dict or not pinned_recipients
            or any(public_id(key) != identity
                   for identity, key in pinned_recipients.items())):
        raise EvidenceRejected("invalid external recipient roster")
    rows = con.execute(
        "SELECT sequence,previous_digest,nonce,manifest_sha256,latest_digest,"
        "payload,event_digest FROM receipt_lineage ORDER BY sequence").fetchall()
    if len(rows) > 10000:
        raise EvidenceRejected("receipt lineage capacity exceeded")
    previous = ZERO
    observed_nonce = set()
    observed_manifest = set()
    observed_target = set()
    for expected_sequence, (sequence, predecessor, nonce, manifest_hash, target,
                            raw, event_hash) in enumerate(rows, 1):
        if (type(sequence) is not int or sequence != expected_sequence
                or predecessor != previous or type(raw) is not bytes
                or digest(raw) != event_hash):
            raise EvidenceRejected("broken or incomplete receiver lineage")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical historical receiver event")
        if (doc["version"] != VERSION or doc["sequence"] != sequence
                or doc["previous_digest"] != previous
                or doc["nonce"] != nonce
                or doc["manifest_sha256"] != manifest_hash
                or doc["latest_digest"] != target
                or doc["decision"] != "HOLD"
                or doc["authorization"] != "DENY"):
            raise EvidenceRejected("historical receipt event changed")
        for field in ("nonce", "manifest_sha256", "inventory_sha256",
                      "latest_digest"):
            check_hex(doc[field])
        check_hex(event_hash)
        if (nonce in observed_nonce or manifest_hash in observed_manifest
                or target in observed_target):
            raise EvidenceRejected("duplicate or equivocated receiver receipt")
        _receipt_from_event(doc, pinned_recipients)
        observed_nonce.add(nonce)
        observed_manifest.add(manifest_hash)
        observed_target.add(target)
        previous = event_hash
    if previous != pinned_head:
        raise EvidenceRejected("receipt lineage rollback or external fork")
    return {"sequence": len(rows), "latest_digest": previous,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            pinned_recipients: dict[str, Ed25519PublicKey]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, pinned_recipients)
        con.execute("COMMIT")
        return result


def append(path: Path, source_receipts: Path, bundle: Path,
           nonce: str, pinned_lineage_latest: str,
           independently_pinned_expected_head: str,
           exporter: Ed25519PublicKey,
           senders: dict[str, Ed25519PublicKey],
           handoff_receivers: dict[str, Ed25519PublicKey],
           receipt_receiver: Ed25519PublicKey,
           pinned_receipt_recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(pinned_lineage_latest)
    # Verify the source receipt and its complete manifest/file inventory.
    verified = inspect_record(source_receipts, bundle, nonce,
                              pinned_lineage_latest, exporter, senders,
                              handoff_receivers, receipt_receiver)
    with closing(connect_receipts(source_receipts)) as source:
        source.execute("BEGIN")
        row = source.execute(
            "SELECT receipt FROM receipts WHERE nonce=? AND latest_digest=?",
            (nonce, pinned_lineage_latest)).fetchone()
        if row is None or type(row[0]) is not bytes:
            raise EvidenceRejected("source receiver receipt unavailable")
        receipt = row[0]
        source.execute("COMMIT")
    # The journal re-verifies this receipt again inside the write transaction.
    identity = public_id(receipt_receiver)
    if identity not in pinned_receipt_recipients:
        raise EvidenceRejected("receipt receiver not independently pinned")
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            current = replay(con, independently_pinned_expected_head,
                             pinned_receipt_recipients)
            if current["sequence"] >= 10000:
                raise EvidenceRejected("receipt history capacity reached")
            payload = {"version": VERSION, "sequence": current["sequence"] + 1,
                       "previous_digest": current["latest_digest"],
                       "nonce": nonce,
                       "manifest_sha256": verified["manifest_sha256"],
                       "inventory_sha256": verified["inventory_sha256"],
                       "latest_digest": verified["latest_digest"],
                       "receiver_id": identity,
                       "receipt_b64": base64.b64encode(receipt).decode("ascii"),
                       "decision": "HOLD", "authorization": "DENY"}
            _receipt_from_event(payload, pinned_receipt_recipients)
            raw = serialize(payload)
            if len(raw) > 8192:
                raise EvidenceRejected("receipt lineage record too large")
            event_hash = digest(raw)
            con.execute("INSERT INTO receipt_lineage VALUES (?,?,?,?,?,?,?)",
                        (payload["sequence"], current["latest_digest"],
                         nonce, verified["manifest_sha256"],
                         verified["latest_digest"], raw, event_hash))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("replayed receipt or competing manifest") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"sequence": current["sequence"] + 1,
            "latest_digest": event_hash,
            "decision": "HOLD", "authorization": "DENY"}
