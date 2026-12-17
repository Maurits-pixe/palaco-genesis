"""PALACO Bluetooth v8.0: independently verifiable signed handoff manifest.

A small read-only export of complete v7.9 transfer lineage (up to 32 records),
with exact byte hashes, an independently pinned manifest-signing key, and
full receiver-side re-verification of the sender/receiver Ed25519 signatures.
An independent latest-lineage digest is REQUIRED, not obtained from the bundle.

Reference/CI only: no real BLE, no trusted remote archive, no release authority.
All verified results remain HOLD / DENY.
"""
from __future__ import annotations

import base64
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
from witness_handoff_lineage_v79 import (
    ZERO, SCHEMA, connect, digest, replay,
)

VERSION = "PALACO-BT-CI-TRANSFER-MANIFEST-V1"
FIELDS = {"version", "count", "latest_digest", "exporter_id",
          "files", "decision", "authorization", "signature"}
LIMIT = 32


def entry_name(sequence: int) -> str:
    if type(sequence) is not int or not 1 <= sequence <= LIMIT:
        raise EvidenceRejected("manifest sequence out of range")
    return f"entry-{sequence:06d}.json"


def unsigned_manifest(rows: list, latest: str,
                      exporter: Ed25519PublicKey) -> dict:
    check_hex(latest)
    if len(rows) > LIMIT:
        raise EvidenceRejected("manifest capacity exceeded")
    names = [{"name": entry_name(sequence), "sha256": digest(raw)}
             for sequence, raw in rows]
    return {"version": VERSION, "count": len(rows), "latest_digest": latest,
            "exporter_id": public_id(exporter), "files": names,
            "decision": "HOLD", "authorization": "DENY"}


def prepare(destination: Path, source: Path, external_latest: str,
            senders: dict[str, Ed25519PublicKey],
            receivers: dict[str, Ed25519PublicKey],
            exporter: Ed25519PrivateKey) -> None:
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise EvidenceRejected("export destination unavailable or already used")
    with closing(connect(source)) as con:
        con.execute("BEGIN")
        # Validate full signed history under a consistent read snapshot.
        current = replay(con, external_latest, senders, receivers)
        rows = con.execute(
            "SELECT sequence,payload FROM lineage ORDER BY sequence").fetchall()
        if len(rows) != current["sequence"] or len(rows) > LIMIT:
            raise EvidenceRejected("exported history changed or too large")
        for expected, (sequence, raw) in enumerate(rows, 1):
            if sequence != expected or type(raw) is not bytes:
                raise EvidenceRejected("invalid exported history sequence")
        con.execute("COMMIT")
    manifest = unsigned_manifest(rows, current["latest_digest"],
                                  exporter.public_key())
    signed = serialize({**manifest, "signature": base64.b64encode(
        exporter.sign(serialize(manifest))).decode("ascii")})
    if len(signed) > 8192:
        raise EvidenceRejected("signed manifest too large")
    # Build the immutable-shaped output in an isolated directory before
    # making it visible at the requested destination.
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        temp_path = Path(temp)
        for sequence, raw in rows:
            (temp_path / entry_name(sequence)).write_bytes(raw)
        (temp_path / "manifest.json").write_bytes(signed)
        os.rename(temp_path, destination)


def inspect_bundle(directory: Path, independently_pinned_latest: str,
                   independent_exporter: Ed25519PublicKey,
                   senders: dict[str, Ed25519PublicKey],
                   receivers: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_latest)
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("transfer bundle absent or unsafe")
    manifest_path = directory / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise EvidenceRejected("transfer manifest missing or unsafe")
    doc = strictly_parse(manifest_path.read_bytes(), FIELDS)
    if serialize(doc) != manifest_path.read_bytes():
        raise EvidenceRejected("noncanonical transfer manifest")
    body = {k: v for k, v in doc.items() if k != "signature"}
    if (doc["version"] != VERSION or
            doc["decision"] != "HOLD" or doc["authorization"] != "DENY" or
            doc["exporter_id"] != public_id(independent_exporter) or
            doc["latest_digest"] != independently_pinned_latest):
        raise EvidenceRejected("manifest authority or lineage anchor mismatch")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("invalid signature type")
        raw_signature = base64.b64decode(doc["signature"], validate=True)
        if len(raw_signature) != 64:
            raise ValueError("signature length invalid")
        independent_exporter.verify(raw_signature, serialize(body))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise EvidenceRejected("manifest signature rejected") from exc
    if (type(doc["count"]) is not int or not 0 <= doc["count"] <= LIMIT or
            type(doc["files"]) is not list or len(doc["files"]) != doc["count"]):
        raise EvidenceRejected("manifest entries invalid")
    expected_names = {"manifest.json"} | {
        entry_name(i) for i in range(1, doc["count"] + 1)}
    if {item.name for item in directory.iterdir()} != expected_names:
        raise EvidenceRejected("missing or unexpected transfer artifact")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(SCHEMA)
        for i, item in enumerate(doc["files"], 1):
            if type(item) is not dict or set(item) != {"name", "sha256"}:
                raise EvidenceRejected("invalid transfer file index")
            name = entry_name(i)
            if item["name"] != name:
                raise EvidenceRejected("unexpected index order")
            check_hex(item["sha256"])
            path = directory / name
            if path.is_symlink() or not path.is_file():
                raise EvidenceRejected("transfer record missing or unsafe")
            raw = path.read_bytes()
            if len(raw) > 8192 or digest(raw) != item["sha256"]:
                raise EvidenceRejected("transfer record byte hash mismatch")
            # Only reconstruct a temporary in-memory audit DB; never trust a
            # provided source database or modify the receiver's true records.
            record = strictly_parse(raw, {
                "version", "sequence", "previous_digest", "handoff_id",
                "journal_digest", "sender_id", "receiver_id", "proposal",
                "acknowledgment", "decision", "authorization"})
            con.execute("INSERT INTO lineage VALUES (?,?,?,?,?,?)",
                        (i, record["previous_digest"], record["handoff_id"],
                         record["journal_digest"], raw, item["sha256"]))
        recovered = replay(con, independently_pinned_latest, senders, receivers)
        if recovered["sequence"] != doc["count"]:
            raise EvidenceRejected("manifest count differs from audited history")
    return {"status": "VERIFIED_REFERENCE_EVIDENCE",
            "count": recovered["sequence"],
            "latest_digest": recovered["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
