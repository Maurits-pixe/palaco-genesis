"""PALACO Bluetooth v9.2: receiver-signed history export and independent replay.

The export contains every exact v9.1 journal event, including its original
v9.0 Ed25519 receiver-signed receipt bytes. A separate export signing key
signs the complete ordered inventory. Independent receivers reconstruct an
in-memory journal and verify EVERY historic signature and hash link using
separately pinned recipient keys and an independently retained high-watermark.

This is a bounded reference snapshot, not remote immutable custody, genuine
Bluetooth transport, an external high-water service, or authorization.
GO-13 remains HOLD/DENY.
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
from witness_publication_receipt_lineage_v91 import (
    FIELDS as EVENT_FIELDS, SCHEMA as HISTORY_SCHEMA,
    connect as connect_history, replay,
)

VERSION = "PALACO-BT-CI-EXPORT-RECEIPT-HISTORY-ARCHIVE-V1"
FIELDS = {"version", "count", "latest_digest", "exporter_id",
          "files", "decision", "authorization", "signature"}
MAX_EVENTS = 32
MAX_EVENT_BYTES = 16384
MAX_MANIFEST_BYTES = 8192


def event_name(index: int) -> str:
    if type(index) is not int or not 1 <= index <= MAX_EVENTS:
        raise EvidenceRejected("signed receipt archive sequence outside limit")
    return f"receipt-{index:06d}.json"


def _body(rows: list[tuple[int, bytes]], independently_pinned_head: str,
          exporter: Ed25519PublicKey) -> dict:
    check_hex(independently_pinned_head)
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("signed receipt archive exceeds event limit")
    files = []
    for expected, (number, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != expected
                or type(raw) is not bytes
                or not raw or len(raw) > MAX_EVENT_BYTES):
            raise EvidenceRejected("missing or oversized signed receipt archive event")
        files.append({"name": event_name(number), "sha256": digest(raw)})
    return {"version": VERSION, "count": len(rows),
            "latest_digest": independently_pinned_head,
            "exporter_id": public_id(exporter),
            "files": files, "decision": "HOLD", "authorization": "DENY"}


def prepare(destination: Path, source: Path,
            independently_pinned_head: str,
            recipients: dict[str, Ed25519PublicKey],
            exporter: Ed25519PrivateKey) -> None:
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise EvidenceRejected("signed receipt archive destination already exists")
    with closing(connect_history(source)) as con:
        con.execute("BEGIN")
        verified = replay(con, independently_pinned_head, recipients)
        rows = con.execute(
            "SELECT sequence,payload FROM received_export_lineage "
            "ORDER BY sequence").fetchall()
        if len(rows) != verified["sequence"] or len(rows) > MAX_EVENTS:
            raise EvidenceRejected("signed receipt archive source is incomplete or too large")
        con.execute("COMMIT")
    body = _body(rows, independently_pinned_head, exporter.public_key())
    manifest = serialize({**body, "signature": base64.b64encode(
        exporter.sign(serialize(body))).decode("ascii")})
    if len(manifest) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("signed receipt archive manifest too large")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp)
        for number, raw in rows:
            (stage / event_name(number)).write_bytes(raw)
        (stage / "manifest.json").write_bytes(manifest)
        os.rename(stage, destination)


def inspect(directory: Path, independently_pinned_head: str,
            independent_exporter: Ed25519PublicKey,
            recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("signed receipt archive unavailable or unsafe")
    manifest = directory / "manifest.json"
    if (manifest.is_symlink() or not manifest.is_file()
            or manifest.stat().st_size > MAX_MANIFEST_BYTES):
        raise EvidenceRejected("signed receipt archive manifest unavailable")
    raw_manifest = manifest.read_bytes()
    doc = strictly_parse(raw_manifest, FIELDS)
    if serialize(doc) != raw_manifest:
        raise EvidenceRejected("noncanonical signed receipt archive manifest")
    if (doc["version"] != VERSION
            or doc["latest_digest"] != independently_pinned_head
            or doc["exporter_id"] != public_id(independent_exporter)
            or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
        raise EvidenceRejected("independent export identity or history pin mismatch")
    signed_body = {key: value for key, value in doc.items() if key != "signature"}
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("archive signature is not text")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature length")
        independent_exporter.verify(signature, serialize(signed_body))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("signed receipt archive signature rejected") from exc
    if (type(doc["count"]) is not int or not 0 <= doc["count"] <= MAX_EVENTS
            or type(doc["files"]) is not list
            or len(doc["files"]) != doc["count"]):
        raise EvidenceRejected("signed receipt archive inventory malformed")
    expected = {"manifest.json"} | {
        event_name(n) for n in range(1, doc["count"] + 1)}
    if {entry.name for entry in directory.iterdir()} != expected:
        raise EvidenceRejected("signed receipt archive missing or extra files")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(HISTORY_SCHEMA)
        for index, info in enumerate(doc["files"], 1):
            if type(info) is not dict or set(info) != {"name", "sha256"}:
                raise EvidenceRejected("invalid receipt archive file descriptor")
            name = event_name(index)
            if info["name"] != name:
                raise EvidenceRejected("signed receipt archive event out of order")
            check_hex(info["sha256"])
            entry = directory / name
            if (entry.is_symlink() or not entry.is_file()
                    or entry.stat().st_size > MAX_EVENT_BYTES):
                raise EvidenceRejected("signed receipt archive event unavailable")
            raw = entry.read_bytes()
            if digest(raw) != info["sha256"]:
                raise EvidenceRejected("signed receipt archive file differs from inventory")
            event = strictly_parse(raw, EVENT_FIELDS)
            if serialize(event) != raw:
                raise EvidenceRejected("noncanonical received signed receipt event")
            con.execute(
                "INSERT INTO received_export_lineage VALUES (?,?,?,?,?,?,?)",
                (index, event["previous_digest"], event["nonce"],
                 event["history_digest"], event["manifest_sha256"],
                 raw, info["sha256"]))
        verified = replay(con, independently_pinned_head, recipients)
        if verified["sequence"] != doc["count"]:
            raise EvidenceRejected("signed receipt archive count mismatch")
    return {"status": "VERIFIED_REFERENCE_SIGNED_RECEIPT_HISTORY",
            "count": verified["sequence"],
            "latest_digest": verified["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
