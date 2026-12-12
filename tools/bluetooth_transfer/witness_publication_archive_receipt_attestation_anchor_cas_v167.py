"""v16.7 separately stored anchor CAS and signed advancement receipts.

Local reference for a separately administered anchor store. No network
service, hardware trust, global consensus or cross-store atomicity.
Caller must independently pin the latest receipt and anchor. HOLD/DENY.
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
from witness_publication_archive_receipt_attestation_anchor_recovery_v166 import inspect_recovery, _anchor
from witness_publication_archive_receipt_attestation_comparison_ledger_v165 import MAX_ENTRIES, MAX_DB

VERSION = "PALACO-BT-CI-ATTESTATION-ANCHOR-CAS-RECEIPT-V1"
FIELDS = {"version", "service_id", "ledger_id", "prior_head", "prior_count",
          "next_head", "next_count", "intent_digest", "intent_nonce",
          "previous_receipt", "issuer_id", "decision", "authorization", "signature"}
MAX_RECEIPT = 8192
SCHEMA = """CREATE TABLE advancements (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 intent_digest TEXT NOT NULL UNIQUE,
 intent_nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def initialize(path: Path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("anchor store destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def _connect(path, read_only):
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("anchor store unavailable or oversized")
    mode = "ro" if read_only else "rw"
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode,
                          uri=True, isolation_level=None, timeout=30)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON" if read_only else "PRAGMA synchronous=FULL")
        return con
    except Exception:
        con.close()
        raise


def _schema(con):
    rows = con.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
    ).fetchall()
    if rows != [("table", "advancements", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected anchor store schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected anchor journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("anchor store exceeds capacity")


def verify_receipt(raw, receipt_pin, service_id, ledger_id, issuer,
                   prior_head, prior_count, previous_receipt):
    for pin in (receipt_pin, service_id, ledger_id, previous_receipt):
        check_hex(pin)
    _anchor(prior_head, prior_count)
    if (previous_receipt == ZERO) != (prior_count == 0):
        raise EvidenceRejected("invalid predecessor receipt")
    if (not isinstance(issuer, Ed25519PublicKey) or type(raw) is not bytes
            or not 0 < len(raw) <= MAX_RECEIPT or digest(raw) != receipt_pin):
        raise EvidenceRejected("receipt or issuer not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    _anchor(doc["next_head"], doc["next_count"])
    for value in (doc["intent_digest"], doc["intent_nonce"]):
        check_hex(value)
    expected = {"version": VERSION, "service_id": service_id,
                "ledger_id": ledger_id, "prior_head": prior_head,
                "prior_count": prior_count, "next_head": doc["next_head"],
                "next_count": prior_count + 1, "intent_digest": doc["intent_digest"],
                "intent_nonce": doc["intent_nonce"], "previous_receipt": previous_receipt,
                "issuer_id": public_id(issuer), "decision": "HOLD",
                "authorization": "DENY"}
    if (doc["next_head"] == prior_head or serialize(doc) != raw
            or serialize({k: v for k, v in doc.items() if k != "signature"})
            != serialize(expected)):
        raise EvidenceRejected("receipt continuity or identity mismatch")
    try:
        encoded = doc["signature"]
        if type(encoded) is not str:
            raise ValueError("non-text signature")
        binary = base64.b64decode(encoded, validate=True)
        if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
            raise ValueError("noncanonical signature")
        issuer.verify(binary, serialize(expected))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid anchor issuer signature") from exc
    return expected


def _replay(con, service_id, ledger_id, issuer, head, count, receipt_pin):
    _schema(con)
    _anchor(head, count)
    for pin in (service_id, ledger_id, receipt_pin):
        check_hex(pin)
    if not isinstance(issuer, Ed25519PublicKey):
        raise EvidenceRejected("independent issuer key required")
    rows = con.execute("SELECT sequence,receipt_digest,intent_digest,intent_nonce,payload "
                       "FROM advancements ORDER BY sequence LIMIT ?",
                       (MAX_ENTRIES + 1,)).fetchall()
    if len(rows) != count:
        raise EvidenceRejected("external anchor count differs from independent pin")
    last_head, last_receipt = ZERO, ZERO
    intents, nonces = set(), set()
    for seq, (number, pin, intent, nonce, raw) in enumerate(rows, 1):
        if number != seq or intent in intents or nonce in nonces:
            raise EvidenceRejected("replayed or reordered anchor receipt")
        body = verify_receipt(raw, pin, service_id, ledger_id, issuer,
                              last_head, seq - 1, last_receipt)
        if body["intent_digest"] != intent or body["intent_nonce"] != nonce:
            raise EvidenceRejected("altered anchor receipt index")
        intents.add(intent)
        nonces.add(nonce)
        last_head, last_receipt = body["next_head"], pin
    if (last_head, last_receipt) != (head, receipt_pin):
        raise EvidenceRejected("external anchor rollback or split history")
    return {"head": head, "count": count, "receipt_digest": receipt_pin,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path, service_id, ledger_id, issuer, head, count, receipt_pin):
    try:
        with closing(_connect(path, True)) as con:
            con.execute("BEGIN")
            outcome = _replay(con, service_id, ledger_id, issuer, head, count, receipt_pin)
            con.execute("COMMIT")
            return outcome
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchor store inspection unavailable") from exc


def advance(path, local_path, service_id, ledger_id, trusted_issuer,
            issuer_key, prior_head, prior_count, previous_receipt,
            raw, intent_pin, prior_originals, event, event_pin, original,
            event_nonce, intent_nonce, archivists, witnesses):
    """Atomic external-reference append. Returns receipt only after COMMIT."""
    if (not isinstance(trusted_issuer, Ed25519PublicKey)
            or not isinstance(issuer_key, Ed25519PrivateKey)
            or public_id(issuer_key.public_key()) != public_id(trusted_issuer)):
        raise EvidenceRejected("issuer key differs from independently trusted key")
    if (not isinstance(local_path, Path) or not isinstance(path, Path)
            or path.resolve() == local_path.resolve()
            or (path.exists() and local_path.exists() and path.samefile(local_path))):
        raise EvidenceRejected("anchor store must be separate from local evidence")
    issuer_id = public_id(trusted_issuer)
    forbidden = set(archivists) | set(witnesses) | set(original["trusted_auditors"])
    for side in (original["first"], original["second"]):
        forbidden.update(side["trusted_archivists"])
        forbidden.update(side["trusted_recipients"])
    if issuer_id in forbidden:
        raise EvidenceRejected("issuer overlaps direct evidence roles")
    try:
        with closing(_connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con, service_id, ledger_id, trusted_issuer,
                    prior_head, prior_count, previous_receipt)
            checked = inspect_recovery(
                local_path, raw, intent_pin, ledger_id, prior_head, prior_count,
                prior_originals, event, event_pin, original, event_nonce,
                intent_nonce, archivists, witnesses, prior_head, prior_count)
            if (checked["status"] != "LOCAL_COMMIT_AWAITS_EXTERNAL_CAS"
                    or checked["ledger_id"] != ledger_id
                    or checked["intent_digest"] != intent_pin
                    or checked["candidate_head"] != event_pin
                    or checked["candidate_count"] != prior_count + 1
                    or checked["decision"] != "HOLD" or checked["authorization"] != "DENY"):
                raise EvidenceRejected("local committed successor not verified")
            body = {"version": VERSION, "service_id": service_id,
                    "ledger_id": ledger_id, "prior_head": prior_head,
                    "prior_count": prior_count, "next_head": event_pin,
                    "next_count": prior_count + 1, "intent_digest": intent_pin,
                    "intent_nonce": intent_nonce, "previous_receipt": previous_receipt,
                    "issuer_id": issuer_id, "decision": "HOLD", "authorization": "DENY"}
            receipt = serialize({**body, "signature": base64.b64encode(
                issuer_key.sign(serialize(body))).decode("ascii")})
            pin = digest(receipt)
            con.execute("INSERT INTO advancements VALUES (?,?,?,?,?)",
                        (prior_count + 1, pin, intent_pin, intent_nonce, receipt))
            _replay(con, service_id, ledger_id, trusted_issuer,
                    event_pin, prior_count + 1, pin)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchor CAS conflict or storage failure") from exc
    return {"status": "REFERENCE_ANCHOR_COMMITTED_REQUIRES_INDEPENDENT_PIN",
            "head": event_pin, "count": prior_count + 1, "receipt_digest": pin,
            "receipt": receipt, "decision": "HOLD", "authorization": "DENY"}


def recover_receipt(path, service_id, ledger_id, issuer, head, count, receipt_pin):
    """Recover exact committed receipt using independently observed new pins."""
    if type(count) is not int or count < 1:
        raise EvidenceRejected("no committed receipt to recover")
    try:
        with closing(_connect(path, True)) as con:
            con.execute("BEGIN")
            _replay(con, service_id, ledger_id, issuer, head, count, receipt_pin)
            raw = con.execute("SELECT payload FROM advancements WHERE sequence=?",
                              (count,)).fetchone()[0]
            if digest(raw) != receipt_pin:
                raise EvidenceRejected("receipt readback differs")
            con.execute("COMMIT")
            return raw
    except sqlite3.Error as exc:
        raise EvidenceRejected("receipt recovery unavailable") from exc
