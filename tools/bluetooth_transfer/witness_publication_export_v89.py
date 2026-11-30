"""PALACO Bluetooth v8.9: signed, independently audited dossier-history export.

Exports exact original v8.8 event bytes in a create-once folder with a signed
manifest naming every file, SHA-256, base anchor and latest history checkpoint.
Receiver reconstructs all events in memory and replays every sender, receiver
and two-of-three anchor signature against caller-pinned public keys.

Bounded reference bundle only (32 events, <=8192 bytes each). Caller must
retain the high-watermark and trust roots OUTSIDE the received archive.
No actual BLE, no external publication, no production authorization.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_lineage_v88 import (
    FIELDS as EVENT_FIELDS, SCHEMA as EVENT_SCHEMA,
    connect as connect_lineage, replay,
)

VERSION = "PALACO-BT-CI-PUBLICATION-DOSSIER-EXPORT-V1"
FIELDS = {"version", "count", "base_sequence", "base_previous", "base_head",
          "latest_history_digest", "exporter_id", "files",
          "decision", "authorization", "signature"}
MAX_EVENTS = 32
MAX_EVENT_SIZE = 8192


def event_name(sequence: int) -> str:
    if type(sequence) is not int or not 1 <= sequence <= MAX_EVENTS:
        raise EvidenceRejected("export event sequence outside bounded range")
    return f"dossier-{sequence:06d}.json"


def _unsigned(rows: list[tuple[int, bytes]],
              base_sequence: int, base_previous: str,
              base_head: str, latest_history_digest: str,
              exporter: Ed25519PublicKey) -> dict:
    check_hex(base_previous)
    check_hex(base_head)
    check_hex(latest_history_digest)
    if type(base_sequence) is not int or not 0 <= base_sequence < 10000:
        raise EvidenceRejected("invalid independent base sequence")
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("too many dossier history events")
    listing = []
    for expected, (seq, raw) in enumerate(rows, 1):
        if seq != expected or type(raw) is not bytes or len(raw) > MAX_EVENT_SIZE:
            raise EvidenceRejected("incomplete or oversized export event")
        listing.append({"name": event_name(seq), "sha256": digest(raw)})
    return {"version": VERSION, "count": len(rows),
            "base_sequence": base_sequence, "base_previous": base_previous,
            "base_head": base_head, "latest_history_digest": latest_history_digest,
            "exporter_id": public_id(exporter), "files": listing,
            "decision": "HOLD", "authorization": "DENY"}


def prepare(destination: Path, source: Path, independently_pinned_history: str,
            base_sequence: int, base_previous: str, base_head: str,
            senders: dict[str, Ed25519PublicKey],
            receivers: dict[str, Ed25519PublicKey],
            anchor_signers: dict[str, Ed25519PublicKey],
            exporter: Ed25519PrivateKey) -> None:
    if destination.is_symlink() or destination.exists() or not destination.parent.is_dir():
        raise EvidenceRejected("export destination already exists or unsafe")
    with closing(connect_lineage(source)) as con:
        con.execute("BEGIN")
        checked = replay(con, independently_pinned_history, base_sequence,
                         base_previous, base_head, senders, receivers, anchor_signers)
        rows = con.execute(
            "SELECT sequence,payload FROM dossier_lineage ORDER BY sequence").fetchall()
        if checked["sequence"] != len(rows) or len(rows) > MAX_EVENTS:
            raise EvidenceRejected("source export history changed or exceeds limit")
        con.execute("COMMIT")
    body = _unsigned(rows, base_sequence, base_previous, base_head,
                     independently_pinned_history, exporter.public_key())
    signed = serialize({**body, "signature": base64.b64encode(
        exporter.sign(serialize(body))).decode("ascii")})
    if len(signed) > MAX_EVENT_SIZE:
        raise EvidenceRejected("export manifest exceeds reference limit")
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        staging = Path(folder)
        for seq, raw in rows:
            (staging / event_name(seq)).write_bytes(raw)
        (staging / "manifest.json").write_bytes(signed)
        os.rename(staging, destination)


def inspect(directory: Path, independently_pinned_history: str,
            independent_base_sequence: int, independent_base_previous: str,
            independent_base_head: str,
            independent_exporter: Ed25519PublicKey,
            senders: dict[str, Ed25519PublicKey],
            receivers: dict[str, Ed25519PublicKey],
            anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_history)
    check_hex(independent_base_previous)
    check_hex(independent_base_head)
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("signed dossier export missing or unsafe")
    manifest_file = directory / "manifest.json"
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise EvidenceRejected("signed dossier export manifest unavailable")
    raw = manifest_file.read_bytes()
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical dossier export manifest")
    if (doc["version"] != VERSION or
            doc["exporter_id"] != public_id(independent_exporter) or
            doc["latest_history_digest"] != independently_pinned_history or
            type(doc["base_sequence"]) is not int or
            doc["base_sequence"] != independent_base_sequence or
            doc["base_previous"] != independent_base_previous or
            doc["base_head"] != independent_base_head or
            doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
        raise EvidenceRejected("independent dossier export trust anchor mismatch")
    body = {key: val for key, val in doc.items() if key != "signature"}
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("nontext signature")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("incorrect Ed25519 signature length")
        independent_exporter.verify(signature, serialize(body))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("dossier export signature invalid") from exc
    if (type(doc["count"]) is not int or not 0 <= doc["count"] <= MAX_EVENTS or
            type(doc["files"]) is not list or len(doc["files"]) != doc["count"]):
        raise EvidenceRejected("incomplete dossier export inventory")
    expected_names = {"manifest.json"} | {
        event_name(i) for i in range(1, doc["count"] + 1)}
    if {path.name for path in directory.iterdir()} != expected_names:
        raise EvidenceRejected("missing or unexpected dossier export file")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(EVENT_SCHEMA)
        for sequence, listing in enumerate(doc["files"], 1):
            if type(listing) is not dict or set(listing) != {"name", "sha256"}:
                raise EvidenceRejected("invalid dossier inventory record")
            filename = event_name(sequence)
            if listing["name"] != filename:
                raise EvidenceRejected("dossier history file order changed")
            check_hex(listing["sha256"])
            path = directory / filename
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_EVENT_SIZE:
                raise EvidenceRejected("missing, unsafe or oversized dossier file")
            event_bytes = path.read_bytes()
            if digest(event_bytes) != listing["sha256"]:
                raise EvidenceRejected("dossier file differs from signed inventory")
            doc_event = strictly_parse(event_bytes, EVENT_FIELDS)
            if serialize(doc_event) != event_bytes:
                raise EvidenceRejected("noncanonical exported dossier")
            con.execute(
                "INSERT INTO dossier_lineage VALUES (?,?,?,?,?,?,?)",
                (sequence, doc_event["previous_digest"], doc_event["nonce"],
                 doc_event["anchor_digest"], doc_event["pending_digest"],
                 event_bytes, listing["sha256"]))
        verified = replay(con, independently_pinned_history,
                          independent_base_sequence, independent_base_previous,
                          independent_base_head, senders, receivers, anchor_signers)
        if verified["sequence"] != doc["count"]:
            raise EvidenceRejected("export inventory and history counts differ")
    return {"status": "VERIFIED_REFERENCE_DOSSIER_EXPORT",
            "count": verified["sequence"], "latest_digest": verified["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
