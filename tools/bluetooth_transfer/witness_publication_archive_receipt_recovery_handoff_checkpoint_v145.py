"""PALACO Bluetooth v14.5 — two-recipient signed registry checkpoint handoff.

Independently verify both v14.4 SQLite histories against externally retained
head/count, original portable archives and original signing keys. The target
must extend the source by EXACTLY ONE signed event, byte-for-byte preserving
the entire original registry prefix. The two immutable database snapshots
must each match their own separately sourced SHA-256 pin. Exactly two
independently trusted recipient Ed25519 keys sign the resulting canonical
checkpoint transfer; a separate externally retained checkpoint SHA-256 is
required for verification.

Neither an offline receipt signature nor local snapshot comparison proves
physical delivery, remote consensus, or advancement of an external pin.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_recovery_handoff_registry_v144 import (
    MAX_DB, MAX_ENTRIES, inspect as inspect_registry,
)

VERSION = "PALACO-BT-CI-RECOVERY-HANDOFF-REGISTRY-CHECKPOINT-TRANSFER-V1"
FIELDS = {"version", "nonce", "prior_head", "next_head",
          "prior_count", "next_count", "prior_database_digest",
          "next_database_digest", "new_event_digest", "recipient_ids",
          "decision", "authorization", "signatures"}
MAX_BYTES = 8192
ROW_QUERY = ("SELECT sequence,event_digest,bundle_digest,nonce,payload "
             "FROM recovery_handoff_events ORDER BY sequence")


def _recipients(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or
            not isinstance(key, Ed25519PublicKey) or public_id(key) != identity
            for identity, key in roster.items())):
        raise EvidenceRejected("two separately trusted transfer recipients required")
    return roster


def _snapshot(path: Path, independent_digest: str) -> list[tuple]:
    check_hex(independent_digest)
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("historical transfer registry snapshot missing")
    for suffix in ("-journal", "-wal", "-shm"):
        if Path(str(path) + suffix).exists():
            raise EvidenceRejected("unsettled transfer SQLite snapshot sidecar")
    before = path.read_bytes()
    if digest(before) != independent_digest or not before.startswith(b"SQLite format 3\x00"):
        raise EvidenceRejected("external transfer SQLite snapshot pin differs")
    try:
        uri = "file:" + quote(str(path.absolute()), safe="/") + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as con:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            rows = con.execute(ROW_QUERY).fetchall()
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("historical transfer snapshot could not be read") from exc
    if path.read_bytes() != before:
        raise EvidenceRejected("registry snapshot changed during verification")
    return rows


def _history(prior_path: Path, next_path: Path, prior_database_digest: str,
             next_database_digest: str, prior_head: str, next_head: str,
             prior_count: int, next_count: int,
             prior_sources: list[dict], next_sources: list[dict],
             trusted_archivists: dict[str, Ed25519PublicKey]) -> dict:
    for value in (prior_head, next_head, prior_database_digest,
                  next_database_digest):
        check_hex(value)
    if (type(prior_count) is not int or type(next_count) is not int
            or not 0 <= prior_count < MAX_ENTRIES
            or next_count != prior_count + 1
            or type(prior_sources) is not list
            or type(next_sources) is not list
            or len(prior_sources) != prior_count
            or len(next_sources) != next_count
            or next_sources[:prior_count] != prior_sources):
        raise EvidenceRejected("exactly one original independently sourced successor required")
    # Check immutable byte pins and sidecars before ANY SQLite connection:
    # opening a DB may automatically recover/delete a suspicious hot journal.
    previous_rows = _snapshot(prior_path, prior_database_digest)
    next_rows = _snapshot(next_path, next_database_digest)
    # Only now replay both fully anchored original histories.
    before = inspect_registry(prior_path, prior_head, prior_count,
                              prior_sources, trusted_archivists)
    after = inspect_registry(next_path, next_head, next_count,
                             next_sources, trusted_archivists)
    if (before["authorization"] != "DENY" or after["authorization"] != "DENY"
            or before["latest_digest"] != prior_head
            or after["latest_digest"] != next_head):
        raise EvidenceRejected("transfer source registry did not verify")
    if (len(previous_rows) != prior_count or len(next_rows) != next_count
            or next_rows[:prior_count] != previous_rows
            or next_rows[-1][0] != next_count
            or next_rows[-1][1] != next_head
            or (previous_rows[-1][1] if previous_rows else ZERO) != prior_head):
        raise EvidenceRejected("historical transfer changed or replaced original registry prefix")
    from witness_publication_archive_receipt_recovery_handoff_registry_v144 import FIELDS as EVENT_FIELDS
    event_raw = next_rows[-1][4]
    doc = strictly_parse(event_raw, EVENT_FIELDS)
    if (serialize(doc) != event_raw or doc["previous_digest"] != prior_head
            or digest(event_raw) != next_head):
        raise EvidenceRejected("transfer successor does not extend exact pinned predecessor")
    return {"prior_head": prior_head, "next_head": next_head,
            "prior_count": prior_count, "next_count": next_count,
            "prior_database_digest": prior_database_digest,
            "next_database_digest": next_database_digest,
            "new_event_digest": next_head}


def _body(snapshots: dict, nonce: str,
          recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    _recipients(recipients)
    return {"version": VERSION, "nonce": nonce, **snapshots,
            "recipient_ids": sorted(recipients),
            "decision": "HOLD", "authorization": "DENY"}


def create_checkpoint(prior_path: Path, next_path: Path,
                      prior_database_digest: str, next_database_digest: str,
                      prior_head: str, next_head: str,
                      prior_count: int, next_count: int,
                      prior_sources: list[dict], next_sources: list[dict],
                      trusted_archivists: dict[str, Ed25519PublicKey],
                      nonce: str,
                      recipients: tuple[Ed25519PrivateKey,
                                        Ed25519PrivateKey]) -> bytes:
    if type(recipients) is not tuple or len(recipients) != 2:
        raise EvidenceRejected("two independent checkpoint receipt signers required")
    roster = {public_id(k.public_key()): k.public_key() for k in recipients}
    snapshots = _history(prior_path, next_path,
                         prior_database_digest, next_database_digest,
                         prior_head, next_head, prior_count, next_count,
                         prior_sources, next_sources, trusted_archivists)
    body = _body(snapshots, nonce, roster)
    signatures = {public_id(k.public_key()):
                  base64.b64encode(k.sign(serialize(body))).decode("ascii")
                  for k in recipients}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("signed recovery handoff checkpoint oversized")
    return raw


def verify_checkpoint(raw: bytes, independent_checkpoint_digest: str,
                      prior_path: Path, next_path: Path,
                      prior_database_digest: str, next_database_digest: str,
                      prior_head: str, next_head: str,
                      prior_count: int, next_count: int,
                      prior_sources: list[dict], next_sources: list[dict],
                      trusted_archivists: dict[str, Ed25519PublicKey],
                      nonce: str,
                      independently_trusted_recipients: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_checkpoint_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BYTES
            or digest(raw) != independent_checkpoint_digest):
        raise EvidenceRejected("transfer checkpoint not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical checkpoint handoff")
    snapshots = _history(prior_path, next_path,
                         prior_database_digest, next_database_digest,
                         prior_head, next_head, prior_count, next_count,
                         prior_sources, next_sources, trusted_archivists)
    body = _body(snapshots, nonce, independently_trusted_recipients)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("checkpoint transfer refers to different source history")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independently_trusted_recipients):
        raise EvidenceRejected("two independent checkpoint receipt signatures missing")
    for identity, key in independently_trusted_recipients.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text Ed25519 signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64 or
                    base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical checkpoint receipt signature")
            key.verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("forged independent checkpoint receipt signature") from exc
    return {"status": "VERIFIED_PINNED_DUAL_RECIPIENT_RECOVERY_REGISTRY_CHECKPOINT",
            "prior_head": prior_head, "next_head": next_head,
            "prior_count": prior_count, "next_count": next_count,
            "checkpoint_digest": independent_checkpoint_digest,
            "decision": "HOLD", "authorization": "DENY"}
