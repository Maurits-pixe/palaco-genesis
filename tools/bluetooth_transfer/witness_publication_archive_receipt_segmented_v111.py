"""PALACO Bluetooth v11.1: bounded segmented, signed v10.9 receipt history export.

Every event is exported exactly once; a signed root binds ordered segment hashes,
count, independently retained journal head and original Ed25519 receipt bytes.
The verifier reconstructs the complete SQLite lineage without trusting the exporter.
Reference-only. No off-device custody or availability. GO-13 HOLD/DENY.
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_lineage_v109 import (
    FIELDS as EVENT_FIELDS, SCHEMA, connect, replay, MAX_EVENTS, MAX_EVENT_BYTES
)

VERSION = "PALACO-BT-CI-SEGMENTED-SIGNED-ARCHIVE-RECEIPT-EXPORT-V1"
FIELDS = {"version", "count", "segment_size", "segments", "latest_digest",
          "exporter_id", "decision", "authorization", "signature"}
SEGMENT_FIELDS = {"sequence", "first", "last", "count", "previous_segment",
                  "events", "decision", "authorization"}
SEGMENT_SIZE = 32
MAX_ROOT_BYTES = 131072
MAX_SEGMENT_BYTES = 1048576
MAX_TOTAL_EVENTS = min(MAX_EVENTS, 10000)
ZERO = "0" * 64


def segment_name(index: int) -> str:
    if type(index) is not int or not 1 <= index <= (MAX_TOTAL_EVENTS + SEGMENT_SIZE - 1) // SEGMENT_SIZE:
        raise EvidenceRejected("segment index outside bound")
    return f"segment-{index:06d}.json"


def _event_info(number: int, raw: bytes) -> dict:
    if type(number) is not int or not 1 <= number <= MAX_TOTAL_EVENTS:
        raise EvidenceRejected("event sequence outside bound")
    if type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES:
        raise EvidenceRejected("event payload outside bound")
    return {"sequence": number, "payload_b64": base64.b64encode(raw).decode("ascii"),
            "sha256": digest(raw)}


def _verify_segment(segment: dict, expected_index: int, expected_first: int,
                    predecessor: str, expected_digest: str) -> list[tuple[int, bytes]]:
    if type(segment) is not dict or set(segment) != SEGMENT_FIELDS:
        raise EvidenceRejected("segment shape invalid")
    if (segment["sequence"] != expected_index
            or segment["first"] != expected_first
            or segment["previous_segment"] != predecessor
            or segment["decision"] != "HOLD"
            or segment["authorization"] != "DENY"):
        raise EvidenceRejected("segment order, predecessor or authorization invalid")
    events = segment["events"]
    if (type(events) is not list or not 1 <= len(events) <= SEGMENT_SIZE
            or type(segment["count"]) is not int
            or segment["count"] != len(events)
            or type(segment["last"]) is not int
            or segment["last"] != expected_first + len(events) - 1):
        raise EvidenceRejected("segment size or coverage invalid")
    result = []
    for index, info in enumerate(events, expected_first):
        if type(info) is not dict or set(info) != {"sequence", "payload_b64", "sha256"}:
            raise EvidenceRejected("invalid event descriptor")
        if type(info["sequence"]) is not int or info["sequence"] != index:
            raise EvidenceRejected("gap or duplicate event sequence")
        check_hex(info["sha256"])
        try:
            if type(info["payload_b64"]) is not str:
                raise ValueError("invalid payload type")
            raw = base64.b64decode(info["payload_b64"], validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid canonical event encoding") from exc
        if (_event_info(index, raw) != info
                or serialize(strictly_parse(raw, EVENT_FIELDS)) != raw):
            raise EvidenceRejected("modified or noncanonical original event")
        result.append((index, raw))
    if digest(serialize(segment)) != expected_digest:
        raise EvidenceRejected("segment digest mismatch")
    return result


def prepare(destination: Path, source: Path, independently_pinned_head: str,
            recipients: dict[str, Ed25519PublicKey],
            exporter: Ed25519PrivateKey) -> None:
    check_hex(independently_pinned_head)
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise EvidenceRejected("destination exists or parent absent")
    with closing(connect(source)) as con:
        con.execute("BEGIN")
        verified = replay(con, independently_pinned_head, recipients)
        rows = con.execute(
            "SELECT sequence,payload FROM received_verified_archive_receipt_intake_lineage "
            "ORDER BY sequence").fetchall()
        if len(rows) != verified["sequence"] or len(rows) > MAX_TOTAL_EVENTS:
            raise EvidenceRejected("history count invalid")
        con.execute("COMMIT")
    if any(type(n) is not int or n != i for i, (n, _) in enumerate(rows, 1)):
        raise EvidenceRejected("source history not contiguous")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp)
        segments = []
        previous = ZERO
        for start in range(0, len(rows), SEGMENT_SIZE):
            group = rows[start:start + SEGMENT_SIZE]
            ordinal = len(segments) + 1
            document = {"sequence": ordinal, "first": group[0][0],
                        "last": group[-1][0], "count": len(group),
                        "previous_segment": previous,
                        "events": [_event_info(n, raw) for n, raw in group],
                        "decision": "HOLD", "authorization": "DENY"}
            raw = serialize(document)
            if len(raw) > MAX_SEGMENT_BYTES:
                raise EvidenceRejected("segment exceeds export limit")
            previous = digest(raw)
            name = segment_name(ordinal)
            (stage / name).write_bytes(raw)
            segments.append({"name": name, "sha256": previous,
                             "first": group[0][0], "last": group[-1][0]})
        body = {"version": VERSION, "count": len(rows),
                "segment_size": SEGMENT_SIZE, "segments": segments,
                "latest_digest": independently_pinned_head,
                "exporter_id": public_id(exporter.public_key()),
                "decision": "HOLD", "authorization": "DENY"}
        root = serialize({**body, "signature": base64.b64encode(
            exporter.sign(serialize(body))).decode("ascii")})
        if len(root) > MAX_ROOT_BYTES:
            raise EvidenceRejected("root manifest exceeds limit")
        (stage / "manifest.json").write_bytes(root)
        os.rename(stage, destination)


def inspect(directory: Path, independently_pinned_head: str,
            independent_exporter: Ed25519PublicKey,
            recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_head)
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("unsafe or missing export directory")
    manifest = directory / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > MAX_ROOT_BYTES:
        raise EvidenceRejected("unsafe or oversized root manifest")
    raw_root = manifest.read_bytes()
    if len(raw_root) > MAX_ROOT_BYTES:
        raise EvidenceRejected("root too large")
    doc = strictly_parse(raw_root, FIELDS)
    if serialize(doc) != raw_root:
        raise EvidenceRejected("noncanonical root manifest")
    if (doc["version"] != VERSION
            or doc["latest_digest"] != independently_pinned_head
            or doc["exporter_id"] != public_id(independent_exporter)
            or doc["decision"] != "HOLD"
            or doc["authorization"] != "DENY"
            or type(doc["segment_size"]) is not int
            or doc["segment_size"] != SEGMENT_SIZE):
        raise EvidenceRejected("root identity, pin or policy invalid")
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("signature type")
        sig = base64.b64decode(doc["signature"], validate=True)
        if len(sig) != 64:
            raise ValueError("signature length")
        independent_exporter.verify(sig, serialize(unsigned))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("root signature rejected") from exc
    if (type(doc["count"]) is not int or not 0 <= doc["count"] <= MAX_TOTAL_EVENTS
            or type(doc["segments"]) is not list
            or len(doc["segments"]) != (doc["count"] + SEGMENT_SIZE - 1) // SEGMENT_SIZE):
        raise EvidenceRejected("root count or segment coverage invalid")
    expected_names = {"manifest.json"} | {
        segment_name(i) for i in range(1, len(doc["segments"]) + 1)}
    if {entry.name for entry in directory.iterdir()} != expected_names:
        raise EvidenceRejected("missing or unexpected export files")
    expected_first = 1
    predecessor = ZERO
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(SCHEMA)
        for index, descriptor in enumerate(doc["segments"], 1):
            if (type(descriptor) is not dict
                    or set(descriptor) != {"name", "sha256", "first", "last"}
                    or descriptor["name"] != segment_name(index)
                    or type(descriptor["first"]) is not int
                    or descriptor["first"] != expected_first):
                raise EvidenceRejected("invalid segment inventory or order")
            check_hex(descriptor["sha256"])
            path = directory / descriptor["name"]
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SEGMENT_BYTES:
                raise EvidenceRejected("unsafe or oversized segment")
            raw = path.read_bytes()
            if len(raw) > MAX_SEGMENT_BYTES or digest(raw) != descriptor["sha256"]:
                raise EvidenceRejected("segment file hash mismatch")
            segment = strictly_parse(raw, SEGMENT_FIELDS)
            if serialize(segment) != raw or segment["last"] != descriptor["last"]:
                raise EvidenceRejected("noncanonical or misbound segment")
            events = _verify_segment(segment, index, expected_first, predecessor,
                                     descriptor["sha256"])
            for number, payload in events:
                event = strictly_parse(payload, EVENT_FIELDS)
                try:
                    con.execute(
                        "INSERT INTO received_verified_archive_receipt_intake_lineage "
                        "VALUES (?,?,?,?,?,?,?)",
                        (number, event["previous_digest"], event["nonce"],
                         event["latest_digest"], event["manifest_sha256"],
                         payload, digest(payload)))
                except sqlite3.IntegrityError as exc:
                    raise EvidenceRejected("duplicate or conflicting historical event") from exc
            expected_first += len(events)
            predecessor = descriptor["sha256"]
        if expected_first - 1 != doc["count"]:
            raise EvidenceRejected("export history incomplete")
        verified = replay(con, independently_pinned_head, recipients)
        if verified["sequence"] != doc["count"]:
            raise EvidenceRejected("export receipt history count mismatch")
    return {"status": "VERIFIED_REFERENCE_SEGMENTED_RECEIPT_HISTORY",
            "count": doc["count"], "segments": len(doc["segments"]),
            "latest_digest": verified["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
