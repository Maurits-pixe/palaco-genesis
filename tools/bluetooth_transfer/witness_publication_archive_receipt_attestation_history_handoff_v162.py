"""PALACO Bluetooth v16.2 — dual-recipient portable signed attestation history.

A bounded deterministic ZIP carries the exact v16.1 SQLite proof-ledger attestation
register, an independently pinned historical head/count manifest and two
different recipient Ed25519 receipts. Export and verification rerun EVERY
original v16.0 signed proof-ledger attestation and both nested v15.0 portable incident
registers through v16.1. The receiver must separately possess original
source evidence, trusted original archivists/recipient keys, independently
retained SHA-256 pins for the ZIP and original database, and exact externally
anchored head/count. No writes to an active register or trust-root advancement.
Offline signing is NOT proof of actual delivery. GO-13 DRAFT/HOLD/DENY.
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
from witness_publication_archive_receipt_proof_ledger_attestation_registry_v161 import (
    MAX_DB, MAX_ENTRIES, inspect as inspect_attestations,
)

VERSION = "PALACO-BT-CI-PORTABLE-SIGNED-ATTESTATION-REGISTRY-V1"
RECEIPT_VERSION = "PALACO-BT-CI-ATTESTATION-REGISTRY-HANDOFF-ACK-V1"
MANIFEST_FIELDS = {"version", "history_head", "history_count",
                   "database_digest", "nonce", "recipient_ids",
                   "decision", "authorization"}
RECEIPT_FIELDS = {"version", "manifest_digest", "recipient_id",
                  "decision", "authorization", "signature"}
FILES = {"manifest.json", "attestation-register.sqlite",
         "receipts/01.json", "receipts/02.json"}
MAX_BUNDLE = MAX_DB + 32768


def _recipients(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str
            or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two different independently trusted comparison recipients required")
    return roster


def _manifest(head: str, count: int, db: bytes, nonce: str,
              recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(head)
    check_hex(nonce)
    _recipients(recipients)
    if (type(count) is not int or not 0 <= count <= MAX_ENTRIES
            or type(db) is not bytes or not 0 < len(db) <= MAX_DB
            or not db.startswith(b"SQLite format 3\x00")):
        raise EvidenceRejected("invalid independently pinned comparison history source")
    return {"version": VERSION, "history_head": head,
            "history_count": count, "database_digest": digest(db),
            "nonce": nonce, "recipient_ids": sorted(recipients),
            "decision": "HOLD", "authorization": "DENY"}


def _receipt_body(manifest_hash: str, key: Ed25519PublicKey) -> dict:
    check_hex(manifest_hash)
    return {"version": RECEIPT_VERSION, "manifest_digest": manifest_hash,
            "recipient_id": public_id(key), "decision": "HOLD",
            "authorization": "DENY"}


def _archive(members: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_STORED
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, members[name])
    result = output.getvalue()
    if len(result) > MAX_BUNDLE:
        raise EvidenceRejected("comparison history handoff exceeds bounded archive size")
    return result


def create_handoff(path: Path, independently_pinned_head: str,
                   independently_pinned_count: int,
                   original_attestations: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   nonce: str,
                   recipient_keys: tuple[Ed25519PrivateKey,
                                         Ed25519PrivateKey]) -> bytes:
    if type(recipient_keys) is not tuple or len(recipient_keys) != 2:
        raise EvidenceRejected("two independent comparison history recipients required")
    recipients = {public_id(k.public_key()): k.public_key() for k in recipient_keys}
    _recipients(recipients)
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("comparison source database missing or unsafe")
    # Inspect before opening SQLite, so a hot journal is NOT silently recovered.
    for suffix in ("-journal", "-wal", "-shm"):
        if Path(str(path) + suffix).exists():
            raise EvidenceRejected("comparison source has an unsettled SQLite sidecar")
    original_db = path.read_bytes()
    checked = inspect_attestations(
        path, independently_pinned_head, independently_pinned_count,
        original_attestations, trusted_archivists)
    if (checked["authorization"] != "DENY"
            or checked["latest_digest"] != independently_pinned_head
            or checked["entries"] != independently_pinned_count
            or path.read_bytes() != original_db):
        raise EvidenceRejected("original signed comparison database changed during export")
    manifest = serialize(_manifest(
        independently_pinned_head, independently_pinned_count,
        original_db, nonce, recipients))
    members = {"manifest.json": manifest, "attestation-register.sqlite": original_db}
    for i, key in enumerate(sorted(
            recipient_keys, key=lambda k: public_id(k.public_key())), 1):
        body = _receipt_body(digest(manifest), key.public_key())
        members[f"receipts/{i:02d}.json"] = serialize({
            **body, "signature": base64.b64encode(
                key.sign(serialize(body))).decode("ascii")})
    return _archive(members)


def verify_handoff(raw: bytes, independent_bundle_digest: str,
                   independent_database_digest: str, independent_head: str,
                   independent_count: int, original_attestations: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   trusted_recipients: dict[str, Ed25519PublicKey],
                   nonce: str) -> dict:
    for value in (independent_bundle_digest, independent_database_digest,
                  independent_head):
        check_hex(value)
    _recipients(trusted_recipients)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BUNDLE
            or digest(raw) != independent_bundle_digest
            or type(independent_count) is not int
            or not 0 <= independent_count <= MAX_ENTRIES):
        raise EvidenceRejected("portable comparison history missing external trusted pins")
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            members = archive.infolist()
            if (len(members) != len(FILES)
                    or {m.filename for m in members} != FILES
                    or any(m.is_dir() or m.compress_type != zipfile.ZIP_STORED
                           or m.file_size > MAX_DB or m.compress_size != m.file_size
                           for m in members)):
                raise EvidenceRejected("unsafe, duplicate or omitted comparison archive member")
            files = {name: archive.read(name) for name in FILES}
    except (OSError, KeyError, ValueError, RuntimeError,
            EOFError, zipfile.BadZipFile) as exc:
        raise EvidenceRejected("invalid portable comparison history archive") from exc
    db = files["attestation-register.sqlite"]
    if digest(db) != independent_database_digest:
        raise EvidenceRejected("comparison database external SHA-256 pin differs")
    manifest = strictly_parse(files["manifest.json"], MANIFEST_FIELDS)
    expected = _manifest(independent_head, independent_count,
                         db, nonce, trusted_recipients)
    if serialize(manifest) != files["manifest.json"] or manifest != expected:
        raise EvidenceRejected("comparison handoff manifest differs from trusted original")
    for i, identity in enumerate(sorted(trusted_recipients), 1):
        signed = files[f"receipts/{i:02d}.json"]
        doc = strictly_parse(signed, RECEIPT_FIELDS)
        body = _receipt_body(digest(files["manifest.json"]),
                             trusted_recipients[identity])
        if (serialize(doc) != signed
                or {key: value for key, value in doc.items()
                    if key != "signature"} != body):
            raise EvidenceRejected("handoff receipt refers to another manifest")
        try:
            encoded = doc["signature"]
            if type(encoded) is not str:
                raise ValueError("non-text Ed25519 signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 handoff receipt")
            trusted_recipients[identity].verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("forged independent comparison handoff recipient") from exc
    # Reconstitute only a temporary SQLite file. Never install an untrusted
    # received archive as an active PALACO comparison register.
    with tempfile.TemporaryDirectory(prefix="palaco-v162-") as directory:
        path = Path(directory) / "attestation-register.sqlite"
        path.write_bytes(db)
        checked = inspect_attestations(path, independent_head, independent_count,
                                      original_attestations, trusted_archivists)
    if (checked["authorization"] != "DENY"
            or checked["entries"] != independent_count
            or checked["latest_digest"] != independent_head):
        raise EvidenceRejected("received comparison history differs from pinned archive")
    return {"status": "VERIFIED_PINNED_PORTABLE_ATTESTATION_HISTORY_HANDOFF",
            "bundle_digest": independent_bundle_digest,
            "database_digest": independent_database_digest,
            "entries": independent_count, "latest_digest": independent_head,
            "recipients": sorted(trusted_recipients),
            "decision": "HOLD", "authorization": "DENY"}
