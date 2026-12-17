"""PALACO Bluetooth v8.3: complete evidence bundle archive and independent replay.

Create-once reference archive of an entire (bounded) v8.2 receiver lineage.
Every event and original v8.0 transfer bundle is preserved as exact bytes.
The recipient independently pins archive signer, historic identities, and the
latest receipt-lineage digest; ALL original signatures are verified on read.
This is local demonstration, not external custody, tamper-proof storage,
automatic authority, atomic publication, or working Bluetooth.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_manifest_v80 import (
    FIELDS as BUNDLE_FIELDS, entry_name, inspect_bundle,
)
from witness_bundle_receipt_v81 import verify_receipt
from witness_receipt_lineage_v82 import (
    FIELDS as EVENT_FIELDS, SCHEMA as LINEAGE_SCHEMA,
    connect as connect_lineage, replay as replay_lineage,
)

VERSION = "PALACO-BT-CI-COMPLETE-ARCHIVE-V1"
FIELDS = {"version", "count", "lineage_digest", "archive_signer_id",
          "entries", "decision", "authorization", "signature"}
MAX_RECEIPTS = 8


def slot(number: int) -> str:
    if type(number) is not int or not 1 <= number <= MAX_RECEIPTS:
        raise EvidenceRejected("archive receipt index out of range")
    return f"receipt-{number:06d}"


def source_entries(source: Path, external_head: str,
                   recipients: dict[str, Ed25519PublicKey]) -> list[tuple[int, bytes]]:
    with closing(connect_lineage(source)) as con:
        con.execute("BEGIN")
        verified = replay_lineage(con, external_head, recipients)
        rows = con.execute(
            "SELECT sequence,payload FROM receipt_lineage ORDER BY sequence").fetchall()
        if len(rows) > MAX_RECEIPTS or len(rows) != verified["sequence"]:
            raise EvidenceRejected("archive must include complete bounded lineage")
        for number, (sequence, raw) in enumerate(rows, 1):
            if sequence != number or type(raw) is not bytes:
                raise EvidenceRejected("receiver lineage changed during snapshot")
        con.execute("COMMIT")
        return rows


def _bundle_names(bundle: Path) -> list[str]:
    manifest_file = bundle / "manifest.json"
    if bundle.is_symlink() or not bundle.is_dir() or (
            manifest_file.is_symlink() or not manifest_file.is_file()):
        raise EvidenceRejected("original transfer bundle unavailable")
    raw = manifest_file.read_bytes()
    manifest = strictly_parse(raw, BUNDLE_FIELDS)
    if serialize(manifest) != raw:
        raise EvidenceRejected("noncanonical original manifest")
    count = manifest["count"]
    if type(count) is not int or not 0 <= count <= 32:
        raise EvidenceRejected("invalid original manifest count")
    return ["manifest.json"] + [entry_name(i) for i in range(1, count + 1)]


def _copy_original(bundle: Path, destination: Path) -> None:
    names = _bundle_names(bundle)
    if {entry.name for entry in bundle.iterdir()} != set(names):
        raise EvidenceRejected("original bundle inventory changed")
    destination.mkdir()
    for name in names:
        path = bundle / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
            raise EvidenceRejected("unsafe original bundle file")
        (destination / name).write_bytes(path.read_bytes())


def prepare(destination: Path, source_lineage: Path,
            independently_pinned_latest: str, bundles: dict[str, Path],
            archive_signer: Ed25519PrivateKey,
            exporters: dict[str, Ed25519PublicKey],
            senders: dict[str, Ed25519PublicKey],
            handoff_receivers: dict[str, Ed25519PublicKey],
            receipt_recipients: dict[str, Ed25519PublicKey]) -> None:
    check_hex(independently_pinned_latest)
    if destination.is_symlink() or destination.exists() or not destination.parent.is_dir():
        raise EvidenceRejected("archive target unavailable or already exists")
    if type(bundles) is not dict:
        raise EvidenceRejected("explicit source bundle inventory required")
    rows = source_entries(source_lineage, independently_pinned_latest,
                          receipt_recipients)
    entries = []
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        staging = Path(tmp)
        for sequence, raw in rows:
            doc = strictly_parse(raw, EVENT_FIELDS)
            nonce = doc["nonce"]
            if nonce not in bundles:
                raise EvidenceRejected("missing original bundle for receipt")
            bundle = Path(bundles[nonce])
            if doc["receiver_id"] not in receipt_recipients:
                raise EvidenceRejected("recipient key not pinned")
            folder = staging / slot(sequence)
            folder.mkdir()
            _copy_original(bundle, folder / "bundle")
            evidence = base64.b64decode(doc["receipt_b64"], validate=True)
            bundle_manifest = strictly_parse(
                (folder / "bundle" / "manifest.json").read_bytes(), BUNDLE_FIELDS)
            exporter_id = bundle_manifest["exporter_id"]
            if type(exporter_id) is not str or exporter_id not in exporters:
                raise EvidenceRejected("original bundle exporter not independently pinned")
            verified = verify_receipt(
                folder / "bundle", evidence, nonce, doc["latest_digest"],
                exporters[exporter_id], senders, handoff_receivers,
                receipt_recipients[doc["receiver_id"]])
            if (verified["manifest_sha256"] != doc["manifest_sha256"]
                    or verified["inventory_sha256"] != doc["inventory_sha256"]):
                raise EvidenceRejected("receipt archive inventory diverged")
            (folder / "event.json").write_bytes(raw)
            entries.append({"sequence": sequence, "nonce": nonce,
                            "event_sha256": digest(raw),
                            "manifest_sha256": verified["manifest_sha256"]})
        if set(bundles) != {item["nonce"] for item in entries}:
            raise EvidenceRejected("extra bundle mapping not allowed")
        payload = {"version": VERSION, "count": len(entries),
                   "lineage_digest": independently_pinned_latest,
                   "archive_signer_id": public_id(archive_signer.public_key()),
                   "entries": entries, "decision": "HOLD",
                   "authorization": "DENY"}
        signed = serialize({**payload, "signature": base64.b64encode(
            archive_signer.sign(serialize(payload))).decode("ascii")})
        if len(signed) > 8192:
            raise EvidenceRejected("archive manifest too large")
        (staging / "archive-manifest.json").write_bytes(signed)
        os.rename(staging, destination)


def inspect(directory: Path, independently_pinned_latest: str,
            trusted_archive_signer: Ed25519PublicKey,
            exporters: dict[str, Ed25519PublicKey],
            senders: dict[str, Ed25519PublicKey],
            handoff_receivers: dict[str, Ed25519PublicKey],
            receipt_recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_latest)
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("archive missing or unsafe")
    manifest_file = directory / "archive-manifest.json"
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise EvidenceRejected("archive manifest missing")
    raw_manifest = manifest_file.read_bytes()
    doc = strictly_parse(raw_manifest, FIELDS)
    if serialize(doc) != raw_manifest:
        raise EvidenceRejected("noncanonical archive manifest")
    if (doc["version"] != VERSION or doc["decision"] != "HOLD"
            or doc["authorization"] != "DENY"
            or doc["archive_signer_id"] != public_id(trusted_archive_signer)
            or doc["lineage_digest"] != independently_pinned_latest):
        raise EvidenceRejected("archive trust anchors do not match")
    payload = {k: v for k, v in doc.items() if k != "signature"}
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("archive signature malformed")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("archive signature length invalid")
        trusted_archive_signer.verify(signature, serialize(payload))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("archive signature rejected") from exc
    if (type(doc["count"]) is not int or not 0 <= doc["count"] <= MAX_RECEIPTS
            or type(doc["entries"]) is not list
            or len(doc["entries"]) != doc["count"]):
        raise EvidenceRejected("archive receipt inventory invalid")
    names = {"archive-manifest.json"} | {
        slot(i) for i in range(1, doc["count"] + 1)}
    if {entry.name for entry in directory.iterdir()} != names:
        raise EvidenceRejected("missing or unexpected archive directory")
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(LINEAGE_SCHEMA)
        for number, entry in enumerate(doc["entries"], 1):
            if (type(entry) is not dict or set(entry) != {
                    "sequence", "nonce", "event_sha256", "manifest_sha256"}
                    or type(entry["sequence"]) is not int
                    or entry["sequence"] != number):
                raise EvidenceRejected("archive index reordered or malformed")
            for name in ("nonce", "event_sha256", "manifest_sha256"):
                check_hex(entry[name])
            folder = directory / slot(number)
            if folder.is_symlink() or not folder.is_dir() or {
                    item.name for item in folder.iterdir()} != {"event.json", "bundle"}:
                raise EvidenceRejected("incomplete receipt archive")
            path = folder / "event.json"
            if path.is_symlink() or not path.is_file():
                raise EvidenceRejected("archived event missing")
            raw = path.read_bytes()
            if len(raw) > 8192 or digest(raw) != entry["event_sha256"]:
                raise EvidenceRejected("archived event content changed")
            event = strictly_parse(raw, EVENT_FIELDS)
            if (event["nonce"] != entry["nonce"]
                    or event["receiver_id"] not in receipt_recipients):
                raise EvidenceRejected("archive receiver binding mismatch")
            bundle = folder / "bundle"
            original_manifest = bundle / "manifest.json"
            if (bundle.is_symlink() or not bundle.is_dir()
                    or original_manifest.is_symlink()
                    or not original_manifest.is_file()):
                raise EvidenceRejected("original archived manifest missing or unsafe")
            bundle_manifest = strictly_parse(
                original_manifest.read_bytes(), BUNDLE_FIELDS)
            exporter_id = bundle_manifest["exporter_id"]
            if type(exporter_id) is not str or exporter_id not in exporters:
                raise EvidenceRejected("archived exporter not independently pinned")
            verified = inspect_bundle(bundle, event["latest_digest"],
                                      exporters[exporter_id], senders, handoff_receivers)
            signed_receipt = base64.b64decode(event["receipt_b64"], validate=True)
            received = verify_receipt(
                bundle, signed_receipt, event["nonce"], event["latest_digest"],
                exporters[exporter_id], senders, handoff_receivers,
                receipt_recipients[event["receiver_id"]])
            if (verified["latest_digest"] != received["latest_digest"]
                    or received["inventory_sha256"] != event["inventory_sha256"]
                    or received["manifest_sha256"] != entry["manifest_sha256"]
                    or received["manifest_sha256"] != event["manifest_sha256"]):
                raise EvidenceRejected("archived full inventory conflict")
            con.execute("INSERT INTO receipt_lineage VALUES (?,?,?,?,?,?,?)",
                        (number, event["previous_digest"], event["nonce"],
                         event["manifest_sha256"], event["latest_digest"],
                         raw, entry["event_sha256"]))
        recovered = replay_lineage(con, independently_pinned_latest,
                                  receipt_recipients)
        if recovered["sequence"] != doc["count"]:
            raise EvidenceRejected("archive history count mismatch")
    return {"status": "VERIFIED_COMPLETE_REFERENCE_ARCHIVE",
            "count": recovered["sequence"], "latest_digest": recovered["latest_digest"],
            "decision": "HOLD", "authorization": "DENY"}
