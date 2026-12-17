"""PALACO Bluetooth v11.0: signed export of complete v10.9 receipt history.

The create-once export contains EVERY canonical v10.9 journal event, preserving
its exact v10.8 receiver-signed receipt bytes. A separately trusted exporter
signs the ordered SHA-256 file inventory and the externally retained history
head. An independent verifier reconstructs a fresh in-memory SQLite journal
and verifies the complete historical receiver-signature and hash chain.

Bounded local reference only. This does not transfer or preserve any underlying
v11.0 archive bytes, demonstrate off-device custody or grant release authority.
GO-13 HOLD/DENY; no merge or deployment.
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
from witness_publication_archive_receipt_lineage_v109 import (
    FIELDS as EVENT_FIELDS, SCHEMA as HISTORY_SCHEMA,
    connect as connect_history, replay,
)

VERSION = "PALACO-BT-CI-SIGNED-ARCHIVE-RECEIPT-LINEAGE-EXPORT-V1"
FIELDS = {"version", "count", "latest_digest", "exporter_id",
          "files", "decision", "authorization", "signature"}
MAX_EVENTS = 32
MAX_EVENT_BYTES = 16384
MAX_MANIFEST_BYTES = 8192


def event_name(index: int) -> str:
    if type(index) is not int or not 1 <= index <= MAX_EVENTS:
        raise EvidenceRejected("signed intake export event index outside limit")
    return f"intake-receipt-{index:06d}.json"


def _body(rows: list[tuple[int, bytes]], independently_pinned_head: str,
          exporter: Ed25519PublicKey) -> dict:
    check_hex(independently_pinned_head)
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("signed intake export exceeds event limit")
    files = []
    for expected, (number, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != expected
                or type(raw) is not bytes or not raw
                or len(raw) > MAX_EVENT_BYTES):
            raise EvidenceRejected("incomplete or oversized signed intake history")
        files.append({"name": event_name(number), "sha256": digest(raw)})
    return {"version": VERSION, "count": len(rows),
            "latest_digest": independently_pinned_head,
            "exporter_id": public_id(exporter),
            "files": files, "decision": "HOLD", "authorization": "DENY"}


def prepare(destination: Path, source: Path,
            independently_pinned_head: str,
            recipients: dict[str, Ed25519PublicKey],
            exporter: Ed25519PrivateKey) -> None:
    if (destination.exists() or destination.is_symlink()
            or not destination.parent.is_dir()):
        raise EvidenceRejected("intake history export destination already exists")
    with closing(connect_history(source)) as con:
        con.execute("BEGIN")
        verified = replay(con, independently_pinned_head, recipients)
        rows = con.execute(
            "SELECT sequence,payload FROM received_verified_archive_receipt_intake_lineage "
            "ORDER BY sequence").fetchall()
        if len(rows) != verified["sequence"] or len(rows) > MAX_EVENTS:
            raise EvidenceRejected("intake history export source changed or over limit")
        con.execute("COMMIT")
    body = _body(rows, independently_pinned_head, exporter.public_key())
    manifest = serialize({**body, "signature": base64.b64encode(
        exporter.sign(serialize(body))).decode("ascii")})
    if len(manifest) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("intake history export manifest too large")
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
        raise EvidenceRejected("signed intake history export missing or unsafe")
    manifest = directory / "manifest.json"
    if (manifest.is_symlink() or not manifest.is_file()
            or manifest.stat().st_size > MAX_MANIFEST_BYTES):
        raise EvidenceRejected("signed intake history export manifest missing")
    raw_manifest = manifest.read_bytes()
    if len(raw_manifest) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("signed intake history manifest exceeds limit")
    document = strictly_parse(raw_manifest, FIELDS)
    if serialize(document) != raw_manifest:
        raise EvidenceRejected("noncanonical signed intake export manifest")
    if (document["version"] != VERSION
            or document["latest_digest"] != independently_pinned_head
            or document["exporter_id"] != public_id(independent_exporter)
            or document["decision"] != "HOLD"
            or document["authorization"] != "DENY"):
        raise EvidenceRejected("untrusted intake export identity or high-water mark")
    unsigned = {k: v for k, v in document.items() if k != "signature"}
    try:
        if type(document["signature"]) is not str:
            raise ValueError("signature must be text")
        signature = base64.b64decode(document["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature length")
        independent_exporter.verify(signature, serialize(unsigned))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("intake export signature invalid") from exc
    if (type(document["count"]) is not int
            or not 0 <= document["count"] <= MAX_EVENTS
            or type(document["files"]) is not list
            or len(document["files"]) != document["count"]):
        raise EvidenceRejected("malformed signed intake export inventory")
    expected = {"manifest.json"} | {
        event_name(n) for n in range(1, document["count"] + 1)}
    if {entry.name for entry in directory.iterdir()} != expected:
        raise EvidenceRejected("missing or unexpected signed intake export file")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(HISTORY_SCHEMA)
        for index, info in enumerate(document["files"], 1):
            if type(info) is not dict or set(info) != {"name", "sha256"}:
                raise EvidenceRejected("invalid signed intake export descriptor")
            name = event_name(index)
            if info["name"] != name:
                raise EvidenceRejected("signed intake export sequence altered")
            check_hex(info["sha256"])
            entry = directory / name
            if (entry.is_symlink() or not entry.is_file()
                    or entry.stat().st_size > MAX_EVENT_BYTES):
                raise EvidenceRejected("signed intake export file unavailable")
            raw = entry.read_bytes()
            if len(raw) > MAX_EVENT_BYTES or digest(raw) != info["sha256"]:
                raise EvidenceRejected("signed intake export file digest mismatch")
            event = strictly_parse(raw, EVENT_FIELDS)
            if serialize(event) != raw:
                raise EvidenceRejected("noncanonical signed intake history event")
            try:
                con.execute(
                    "INSERT INTO received_verified_archive_receipt_intake_lineage VALUES (?,?,?,?,?,?,?)",
                    (index, event["previous_digest"], event["nonce"],
                     event["latest_digest"], event["manifest_sha256"],
                     raw, info["sha256"]))
            except sqlite3.IntegrityError as exc:
                raise EvidenceRejected("conflicting exported intake event") from exc
        verified = replay(con, independently_pinned_head, recipients)
        if verified["sequence"] != document["count"]:
            raise EvidenceRejected("signed intake archive event count mismatch")
    return {"status": "VERIFIED_REFERENCE_SIGNED_ARCHIVE_RECEIPT_LINEAGE",
            "count": verified["sequence"],
            "latest_digest": verified["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
