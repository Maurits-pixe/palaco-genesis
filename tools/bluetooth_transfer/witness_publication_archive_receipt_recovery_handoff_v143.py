"""PALACO Bluetooth v14.3 — portable, dual-receipted recovery archive handoff.

Exports exact v14.2 SQLite recovery ledger bytes plus immutable historical
comparison-ledger snapshots into a deterministic ZIP with a canonical
manifest. Two different recipient Ed25519 keys sign the exact manifest:
these are candidate offline receipt signatures, NOT evidence of external
physical delivery. Import requires independent ZIP, ledger head/count,
snapshot SHA-256 pins, trusted archivist and recipient keys and ALL original
v14.1 source evidence, then replays the v14.2 history after reconstructing
snapshot paths in a temporary directory. Missing, extra or altered members
fail closed. No archive is installed or trust anchor advanced on import.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from io import BytesIO
from pathlib import Path
import tempfile
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_recovery_history_v142 import (
    MAX_DB, MAX_ENTRIES, inspect as inspect_history,
)

VERSION = "PALACO-BT-CI-PORTABLE-RECOVERY-HISTORY-HANDOFF-V1"
MANIFEST_FIELDS = {"version", "history_head", "history_count", "ledger_digest",
                   "snapshots", "recipient_ids", "nonce",
                   "decision", "authorization"}
RECEIPT_FIELDS = {"version", "manifest_digest", "recipient_id",
                  "decision", "authorization", "signature"}
RECEIPT_VERSION = "PALACO-BT-CI-RECOVERY-HANDOFF-ACK-V1"
MAX_BUNDLE = 32 * 1024 * 1024
MAX_SNAPSHOT = MAX_DB


def _recipients(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two distinct independently trusted handoff recipients required")
    return roster


def _snapshot_bytes(sources: list[dict]) -> list[bytes]:
    if type(sources) is not list or len(sources) > MAX_ENTRIES:
        raise EvidenceRejected("historical handoff sources invalid")
    result = []
    for source in sources:
        if type(source) is not dict or "path" not in source:
            raise EvidenceRejected("historical snapshot source absent")
        path = source["path"]
        if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
                or path.stat().st_size > MAX_SNAPSHOT
                or digest(path.read_bytes()) != source.get("independent_snapshot_digest")):
            raise EvidenceRejected("historical recovery source snapshot not externally pinned")
        result.append(path.read_bytes())
    return result


def _manifest(head: str, count: int, ledger: bytes, snapshots: list[bytes],
              nonce: str, recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(head)
    check_hex(nonce)
    _recipients(recipients)
    if (type(count) is not int or count < 0 or count > MAX_ENTRIES
            or type(ledger) is not bytes or len(ledger) > MAX_DB
            or len(snapshots) != count):
        raise EvidenceRejected("recovery history handoff count/ledger invalid")
    return {"version": VERSION, "history_head": head, "history_count": count,
            "ledger_digest": digest(ledger),
            "snapshots": [{"name": f"snapshots/{i:06d}.sqlite",
                           "digest": digest(raw)}
                          for i, raw in enumerate(snapshots, 1)],
            "recipient_ids": sorted(recipients), "nonce": nonce,
            "decision": "HOLD", "authorization": "DENY"}


def _ack_body(manifest_digest: str, recipient: Ed25519PublicKey) -> dict:
    check_hex(manifest_digest)
    return {"version": RECEIPT_VERSION, "manifest_digest": manifest_digest,
            "recipient_id": public_id(recipient),
            "decision": "HOLD", "authorization": "DENY"}


def _encode_zip(files: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            record = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            record.compress_type = zipfile.ZIP_STORED
            record.external_attr = 0o600 << 16
            archive.writestr(record, files[name])
    result = output.getvalue()
    if len(result) > MAX_BUNDLE:
        raise EvidenceRejected("portable recovery archive exceeds bounded size")
    return result


def create_handoff(path: Path, independent_head: str, independent_count: int,
                   independent_sources: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   nonce: str,
                   recipient_keys: tuple[Ed25519PrivateKey,
                                         Ed25519PrivateKey]) -> bytes:
    if type(recipient_keys) is not tuple or len(recipient_keys) != 2:
        raise EvidenceRejected("two offline recovery receipt signers required")
    recipients = {public_id(k.public_key()): k.public_key() for k in recipient_keys}
    _recipients(recipients)
    checked = inspect_history(path, independent_head, independent_count,
                              independent_sources, trusted_archivists)
    if checked["authorization"] != "DENY":
        raise EvidenceRejected("handoff source history not deny-only")
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("unsafe recovery source archive path")
    ledger = path.read_bytes()
    snapshots = _snapshot_bytes(independent_sources)
    manifest = serialize(_manifest(independent_head, independent_count,
                                   ledger, snapshots, nonce, recipients))
    files = {"manifest.json": manifest, "recovery-ledger.sqlite": ledger}
    for i, raw in enumerate(snapshots, 1):
        files[f"snapshots/{i:06d}.sqlite"] = raw
    for i, key in enumerate(sorted(recipient_keys, key=lambda k: public_id(k.public_key())), 1):
        body = _ack_body(digest(manifest), key.public_key())
        files[f"receipts/{i:02d}.json"] = serialize({
            **body, "signature": base64.b64encode(
                key.sign(serialize(body))).decode("ascii")})
    return _encode_zip(files)


def verify_handoff(raw: bytes, independent_bundle_digest: str,
                   independent_head: str, independent_count: int,
                   independently_pinned_snapshot_digests: list[str],
                   independent_sources: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   trusted_recipients: dict[str, Ed25519PublicKey],
                   nonce: str) -> dict:
    check_hex(independent_bundle_digest)
    check_hex(independent_head)
    check_hex(nonce)
    _recipients(trusted_recipients)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BUNDLE
            or digest(raw) != independent_bundle_digest
            or type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES
            or type(independently_pinned_snapshot_digests) is not list
            or len(independently_pinned_snapshot_digests) != independent_count
            or type(independent_sources) is not list
            or len(independent_sources) != independent_count):
        raise EvidenceRejected("portable history missing independent roots or source count")
    for value in independently_pinned_snapshot_digests:
        check_hex(value)
    names = {"manifest.json", "recovery-ledger.sqlite", "receipts/01.json",
             "receipts/02.json"} | {
        f"snapshots/{i:06d}.sqlite" for i in range(1, independent_count + 1)}
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            members = archive.infolist()
            if (len(members) != len(names)
                    or {m.filename for m in members} != names
                    or any(m.compress_type != zipfile.ZIP_STORED
                           or m.file_size > MAX_SNAPSHOT or m.compress_size != m.file_size
                           or m.is_dir() for m in members)):
                raise EvidenceRejected("unsafe, missing or duplicate handoff archive member")
            files = {name: archive.read(name) for name in names}
    except (OSError, KeyError, ValueError, RuntimeError, EOFError,
            zipfile.BadZipFile) as exc:
        raise EvidenceRejected("invalid historical recovery handoff archive") from exc
    doc = strictly_parse(files["manifest.json"], MANIFEST_FIELDS)
    if serialize(doc) != files["manifest.json"]:
        raise EvidenceRejected("noncanonical historical recovery handoff manifest")
    snapshots = [files[f"snapshots/{i:06d}.sqlite"]
                 for i in range(1, independent_count + 1)]
    expected = _manifest(independent_head, independent_count,
                         files["recovery-ledger.sqlite"], snapshots,
                         nonce, trusted_recipients)
    if doc != expected:
        raise EvidenceRejected("handoff report differs from independently trusted source")
    for i, blob in enumerate(snapshots):
        if digest(blob) != independently_pinned_snapshot_digests[i]:
            raise EvidenceRejected("historical recovery snapshot external pin changed")
        if independent_sources[i].get("independent_snapshot_digest") != digest(blob):
            raise EvidenceRejected("original snapshot source cannot be rebound")
    for i, identity in enumerate(sorted(trusted_recipients), 1):
        receipt = files[f"receipts/{i:02d}.json"]
        signed = strictly_parse(receipt, RECEIPT_FIELDS)
        body = _ack_body(digest(files["manifest.json"]), trusted_recipients[identity])
        if (serialize(signed) != receipt
                or {k: v for k, v in signed.items() if k != "signature"} != body):
            raise EvidenceRejected("handoff acknowledgement signs another manifest")
        try:
            sig = signed["signature"]
            if type(sig) is not str:
                raise ValueError("non-text receipt signature")
            binary = base64.b64decode(sig, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != sig):
                raise ValueError("noncanonical handoff receipt signature")
            trusted_recipients[identity].verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("forged independent recipient handoff acknowledgement") from exc
    # Replay over temporary source files; NEVER trust mutable original paths
    # nor write back a received archive into an active ledger.
    with tempfile.TemporaryDirectory(prefix="palaco-v143-") as directory:
        root = Path(directory)
        ledger = root / "recovery-ledger.sqlite"
        ledger.write_bytes(files["recovery-ledger.sqlite"])
        replay_sources = []
        for i, blob in enumerate(snapshots, 1):
            path = root / f"snapshot-{i:06d}.sqlite"
            path.write_bytes(blob)
            replay_sources.append({**independent_sources[i - 1], "path": path})
        checked = inspect_history(ledger, independent_head, independent_count,
                                  replay_sources, trusted_archivists)
    if checked["authorization"] != "DENY" or checked["latest_digest"] != independent_head:
        raise EvidenceRejected("portable recovery history replay diverged")
    return {"status": "VERIFIED_PINNED_PORTABLE_RECOVERY_HISTORY_HANDOFF",
            "bundle_digest": independent_bundle_digest, "entries": independent_count,
            "latest_digest": independent_head, "recipients": sorted(trusted_recipients),
            "decision": "HOLD", "authorization": "DENY"}
