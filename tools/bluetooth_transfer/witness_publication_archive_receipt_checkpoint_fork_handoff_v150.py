"""PALACO Bluetooth v15.0 — dual-acknowledged portable fork incident register.

A deterministic bounded ZIP carries an exact SQLite v14.9 incident register
snapshot, canonical high-water manifest, and TWO Ed25519 recipient receipts.
The importer requires an independently retained ZIP pin, external v14.9
head/count, original incident proof + all nested independently pinned v14.8
and v14.6 chains, and separately trusted registry archivists/recipients.
Every original event is replayed from the received ZIP against v14.9 before
the transfer is accepted. An offline acknowledgement is a signed claim,
not physical delivery, consensus, revocation authority or release.
GO-13 DRAFT/HOLD/DENY. No merge or deployment.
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
from witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149 import (
    MAX_DB, MAX_ENTRIES, inspect as inspect_incident_history,
)

VERSION = "PALACO-BT-CI-PORTABLE-SIGNED-FORK-INCIDENT-LEDGER-V1"
RECEIPT_VERSION = "PALACO-BT-CI-FORK-INCIDENT-ARCHIVE-ACK-V1"
MANIFEST_FIELDS = {"version", "history_head", "history_count",
                   "database_digest", "nonce", "recipient_ids",
                   "decision", "authorization"}
RECEIPT_FIELDS = {"version", "manifest_digest", "recipient_id",
                  "decision", "authorization", "signature"}
FILES = {"manifest.json", "fork-incidents.sqlite",
         "receipts/01.json", "receipts/02.json"}
MAX_BUNDLE = MAX_DB + 32768


def _recipients(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or
            not isinstance(key, Ed25519PublicKey) or public_id(key) != identity
            for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted fork archive recipients required")
    return roster


def _body(head: str, count: int, db: bytes, nonce: str,
          recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(head)
    check_hex(nonce)
    _recipients(recipients)
    if (type(count) is not int or not 0 <= count <= MAX_ENTRIES
            or type(db) is not bytes or not 0 < len(db) <= MAX_DB
            or not db.startswith(b"SQLite format 3\x00")):
        raise EvidenceRejected("invalid independently sourced fork ledger")
    return {"version": VERSION, "history_head": head,
            "history_count": count, "database_digest": digest(db),
            "nonce": nonce, "recipient_ids": sorted(recipients),
            "decision": "HOLD", "authorization": "DENY"}


def _receipt_body(manifest_hash: str, key: Ed25519PublicKey) -> dict:
    check_hex(manifest_hash)
    return {"version": RECEIPT_VERSION, "manifest_digest": manifest_hash,
            "recipient_id": public_id(key), "decision": "HOLD",
            "authorization": "DENY"}


def _zip(members: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_STORED
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, members[name])
    result = output.getvalue()
    if len(result) > MAX_BUNDLE:
        raise EvidenceRejected("fork incident export too large")
    return result


def create_handoff(path: Path, independently_pinned_head: str,
                   independently_pinned_count: int,
                   original_incidents: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   nonce: str,
                   recipient_keys: tuple[Ed25519PrivateKey,
                                         Ed25519PrivateKey]) -> bytes:
    if type(recipient_keys) is not tuple or len(recipient_keys) != 2:
        raise EvidenceRejected("two independent incident archive recipients required")
    roster = {public_id(k.public_key()): k.public_key() for k in recipient_keys}
    _recipients(roster)
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("unsafe source incident history")
    for suffix in ("-journal", "-wal", "-shm"):
        if Path(str(path) + suffix).exists():
            raise EvidenceRejected("uncertain original incident ledger transaction")
    db = path.read_bytes()
    checked = inspect_incident_history(
        path, independently_pinned_head, independently_pinned_count,
        original_incidents, trusted_archivists)
    if checked["authorization"] != "DENY" or db != path.read_bytes():
        raise EvidenceRejected("incident history changed during handoff")
    manifest = serialize(_body(independently_pinned_head,
                               independently_pinned_count, db, nonce, roster))
    members = {"manifest.json": manifest, "fork-incidents.sqlite": db}
    for i, key in enumerate(sorted(recipient_keys,
                                   key=lambda k: public_id(k.public_key())), 1):
        body = _receipt_body(digest(manifest), key.public_key())
        members[f"receipts/{i:02d}.json"] = serialize({
            **body, "signature": base64.b64encode(
                key.sign(serialize(body))).decode("ascii")})
    return _zip(members)


def verify_handoff(raw: bytes, independently_pinned_bundle_digest: str,
                   independently_pinned_head: str,
                   independently_pinned_count: int,
                   independently_pinned_database_digest: str,
                   original_incidents: list[dict],
                   trusted_archivists: dict[str, Ed25519PublicKey],
                   trusted_recipients: dict[str, Ed25519PublicKey],
                   nonce: str) -> dict:
    for value in (independently_pinned_bundle_digest,
                  independently_pinned_head, independently_pinned_database_digest):
        check_hex(value)
    _recipients(trusted_recipients)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BUNDLE
            or digest(raw) != independently_pinned_bundle_digest
            or type(independently_pinned_count) is not int
            or not 0 <= independently_pinned_count <= MAX_ENTRIES):
        raise EvidenceRejected("fork archive missing independent pins")
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            members = archive.infolist()
            if (len(members) != len(FILES)
                    or {m.filename for m in members} != FILES
                    or any(m.is_dir() or m.compress_type != zipfile.ZIP_STORED
                           or m.file_size > MAX_DB or m.compress_size != m.file_size
                           for m in members)):
                raise EvidenceRejected("fork archive has unsafe or unexpected members")
            files = {name: archive.read(name) for name in FILES}
    except (OSError, KeyError, ValueError, RuntimeError,
            EOFError, zipfile.BadZipFile) as exc:
        raise EvidenceRejected("invalid portable fork incident archive") from exc
    if digest(files["fork-incidents.sqlite"]) != independently_pinned_database_digest:
        raise EvidenceRejected("fork incident original SQLite source pin differs")
    manifest = strictly_parse(files["manifest.json"], MANIFEST_FIELDS)
    expected = _body(independently_pinned_head,
                     independently_pinned_count, files["fork-incidents.sqlite"],
                     nonce, trusted_recipients)
    if serialize(manifest) != files["manifest.json"] or manifest != expected:
        raise EvidenceRejected("fork incident handoff manifest substituted")
    for i, identity in enumerate(sorted(trusted_recipients), 1):
        raw_receipt = files[f"receipts/{i:02d}.json"]
        doc = strictly_parse(raw_receipt, RECEIPT_FIELDS)
        body = _receipt_body(digest(files["manifest.json"]),
                             trusted_recipients[identity])
        if (serialize(doc) != raw_receipt
                or {key: value for key, value in doc.items()
                    if key != "signature"} != body):
            raise EvidenceRejected("incident receipt signs different manifest")
        try:
            sig = doc["signature"]
            if type(sig) is not str:
                raise ValueError("invalid signature representation")
            binary = base64.b64decode(sig, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != sig):
                raise ValueError("noncanonical recipient signature")
            trusted_recipients[identity].verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("forged independent incident recipient acknowledgement") from exc
    with tempfile.TemporaryDirectory(prefix="palaco-v150-") as directory:
        path = Path(directory) / "fork-incidents.sqlite"
        path.write_bytes(files["fork-incidents.sqlite"])
        checked = inspect_incident_history(
            path, independently_pinned_head, independently_pinned_count,
            original_incidents, trusted_archivists)
    if (checked["authorization"] != "DENY"
            or checked["latest_digest"] != independently_pinned_head
            or checked["entries"] != independently_pinned_count):
        raise EvidenceRejected("received historical incident register diverged")
    return {"status": "VERIFIED_PINNED_PORTABLE_FORK_INCIDENT_HANDOFF",
            "bundle_digest": independently_pinned_bundle_digest,
            "latest_digest": independently_pinned_head,
            "entries": independently_pinned_count,
            "recipients": sorted(trusted_recipients),
            "decision": "HOLD", "authorization": "DENY"}
