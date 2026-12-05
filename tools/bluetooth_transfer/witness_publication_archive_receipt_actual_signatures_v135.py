"""PALACO Bluetooth v13.5 — actual historical proof signature participation.

v13.4 certifies that each key belongs to a historical role roster. This
additional deny-only attestable manifest confirms which keys ACTUALLY signed
the original v12.7 checkpoint and v12.8 archive succession receipts.
The original canonical signed records are rechecked cryptographically,
through v13.4's full replay and explicit signature checks. A dual-governor
manifest binds exact per-signature digests; independent pins remain mandatory.

Only these two formats are covered. No invented checkpoint witness, auditor,
or archive-manager signature semantics. GO-13 HOLD/DENY. No deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from io import BytesIO
import tempfile
import zipfile
from pathlib import Path
import sqlite3
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_role_coverage_v134 import (
    verify_coverage, _governance_roster_at_epoch,
)
from witness_publication_archive_receipt_conflict_archive_v127 import (
    FIELDS as CHECKPOINT_FIELDS, _body as checkpoint_body,
)
from witness_publication_archive_receipt_conflict_archive_succession_v128 import (
    FIELDS as SUCCESSION_FIELDS, _verify_receipts,
)

VERSION = "PALACO-BT-CI-ACTUAL-HISTORIC-SIGNATURE-PARTICIPATION-V1"
FIELDS = {"version", "v132_digest", "coverage_digest", "source_index",
          "checkpoint_digest", "participation", "governor_ids",
          "decision", "authorization", "signatures"}
MAX_BYTES = 16384
MAX_SQLITE_BYTES = 16 * 1024 * 1024


def _signature_bytes(value: object) -> bytes:
    try:
        if type(value) is not str:
            raise ValueError("signature must be text")
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != value:
            raise ValueError("noncanonical signature")
        return raw
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid historical proof signature bytes") from exc


def _participation(source: dict, index: int, v132_zip: bytes) -> list[dict]:
    if (type(source) is not dict or type(index) is not int
            or not 0 <= index < 10000):
        raise EvidenceRejected("invalid historical signature source selector")
    raw = source.get("checkpoint")
    if type(raw) is not bytes:
        raise EvidenceRejected("original signed archive checkpoint missing")
    doc = strictly_parse(raw, CHECKPOINT_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical archive checkpoint evidence")
    checkpoint_keys = source.get("checkpoint_custodians")
    if (type(checkpoint_keys) is not dict or len(checkpoint_keys) != 2
            or type(doc["signatures"]) is not dict
            or set(doc["signatures"]) != set(checkpoint_keys)):
        raise EvidenceRejected("missing actual signed checkpoint custodians")
    body = checkpoint_body(
        source["nonce"], doc["sequence"], source["journal_head"],
        source["previous_checkpoint"], checkpoint_keys)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("checkpoint signature fields differ from original evidence")
    participation = []
    for identity, key in sorted(checkpoint_keys.items()):
        if type(identity) is not str or not isinstance(key, Ed25519PublicKey) or public_id(key) != identity:
            raise EvidenceRejected("historical checkpoint key identity substitution")
        signature = _signature_bytes(doc["signatures"][identity])
        try:
            key.verify(signature, serialize(body))
        except InvalidSignature as exc:
            raise EvidenceRejected("checkpoint signature cryptographic mismatch") from exc
        participation.append({"role": "checkpoint_custodians", "key_id": identity,
                              "signature_digest": digest(signature)})
    # v12.6 source["journal"] points to split_view_conflicts, NOT the
    # v12.8 archive succession table. Read the original succession.sqlite
    # inside the precise v13.2 -> v13.1 -> v13.0 signed archive instead.
    if type(v132_zip) is not bytes or not v132_zip or len(v132_zip) > 64 * 1024 * 1024:
        raise EvidenceRejected("bounded v13.2 signed archive required")
    try:
        archived = v132_zip
        for member in ("bundle-v131.zip", "bundle-v130.zip", "succession.sqlite"):
            with zipfile.ZipFile(BytesIO(archived), "r") as packed:
                members = packed.infolist()
                if (len(members) != len({item.filename for item in members})
                        or member not in {item.filename for item in members}):
                    raise EvidenceRejected("missing or duplicate signed succession archive")
                info = packed.getinfo(member)
                if (info.file_size > MAX_SQLITE_BYTES
                        or info.compress_type != zipfile.ZIP_STORED
                        or info.compress_size != info.file_size):
                    raise EvidenceRejected("unsafe archived succession member")
                archived = packed.read(member)
        if not archived.startswith(b"SQLite format 3\\x00"):
            raise EvidenceRejected("invalid original succession database")
        with tempfile.TemporaryDirectory(prefix="palaco-v135-") as directory:
            journal = Path(directory) / "succession.sqlite"
            journal.write_bytes(archived)
            uri = "file:" + quote(str(journal.absolute()), safe="/") + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as con:
                row = con.execute(
                    "SELECT checkpoint_digest,event_digest,payload "
                    "FROM conflict_archive_succession WHERE sequence=?", (index + 1,)).fetchone()
    except (sqlite3.Error, zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
        raise EvidenceRejected("signed archived succession evidence unreadable") from exc
    if row is None or type(row[2]) is not bytes or digest(row[2]) != row[1]:
        raise EvidenceRejected("missing or tampered historical succession receipt row")
    event = strictly_parse(row[2], SUCCESSION_FIELDS)
    if (serialize(event) != row[2] or event["sequence"] != index + 1
            or event["checkpoint_digest"] != digest(raw)
            or row[0] != digest(raw)
            or type(event["receipts"]) is not list
            or len(event["receipts"]) != 2):
        raise EvidenceRejected("succession signatures do not reference original checkpoint")
    receipt_keys = source.get("receipt_custodians")
    if type(receipt_keys) is not dict or len(receipt_keys) != 2:
        raise EvidenceRejected("historical archive receipt custodians missing")
    receipts = [_signature_receipt(encoded) for encoded in event["receipts"]]
    _verify_receipts(receipts, index + 1, event["previous_digest"],
                     digest(raw), receipt_keys)
    receipt_sigs = {}
    from witness_publication_archive_receipt_conflict_archive_succession_v128 import RECEIPT_FIELDS
    for receipt in receipts:
        signed = strictly_parse(receipt, RECEIPT_FIELDS)
        identity = signed["custodian_id"]
        receipt_sigs[identity] = digest(_signature_bytes(signed["signature"]))
    if set(receipt_sigs) != set(receipt_keys):
        raise EvidenceRejected("actual historical receipt signers incomplete")
    for identity in sorted(receipt_sigs):
        participation.append({"role": "receipt_custodians", "key_id": identity,
                              "signature_digest": receipt_sigs[identity]})
    return sorted(participation, key=lambda x: (x["role"], x["key_id"]))


def _signature_receipt(encoded: object) -> bytes:
    if type(encoded) is not str:
        raise EvidenceRejected("historical receipt must be canonical base64")
    try:
        data = base64.b64decode(encoded, validate=True)
        if base64.b64encode(data).decode("ascii") != encoded:
            raise ValueError("noncanonical receipt")
        return data
    except (TypeError, ValueError, binascii.Error) as exc:
        raise EvidenceRejected("invalid archive succession receipt encoding") from exc


def _body(v132_digest: str, coverage_digest: str,
          source: dict, index: int, v132_zip: bytes,
          governors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(v132_digest)
    check_hex(coverage_digest)
    if (type(governors) is not dict or len(governors) != 2
            or any(type(identity) is not str or not isinstance(key, Ed25519PublicKey)
                   or public_id(key) != identity for identity, key in governors.items())):
        raise EvidenceRejected("two trusted governance signatures required")
    return {"version": VERSION, "v132_digest": v132_digest,
            "coverage_digest": coverage_digest, "source_index": index,
            "checkpoint_digest": digest(source["checkpoint"]),
            "participation": _participation(source, index, v132_zip),
            "governor_ids": sorted(governors),
            "decision": "HOLD", "authorization": "DENY"}


def create_participation(v132_digest: str, coverage_digest: str,
                         source: dict, source_index: int, v132_zip: bytes,
                         governors: tuple[Ed25519PrivateKey,
                                          Ed25519PrivateKey]) -> bytes:
    if type(governors) is not tuple or len(governors) != 2:
        raise EvidenceRejected("two distinct historic participation governors required")
    roster = {public_id(k.public_key()): k.public_key() for k in governors}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate participation governor")
    if digest(v132_zip) != v132_digest:
        raise EvidenceRejected("archive/source digest mismatch")
    body = _body(v132_digest, coverage_digest, source, source_index, v132_zip, roster)
    signatures = {public_id(k.public_key()):
                  base64.b64encode(k.sign(serialize(body))).decode("ascii")
                  for k in governors}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("historical participation manifest oversized")
    return raw


def verify_participation(raw: bytes, independent_participation_digest: str,
                         coverage: bytes, independent_coverage_digest: str,
                         v132_zip: bytes, v132_verification_args: dict,
                         original_source_descriptors: list[dict],
                         trusted_genesis: dict[str, Ed25519PublicKey],
                         pinned_genesis_digest: str,
                         pinned_transition_head: str,
                         pinned_transition_count: int,
                         certificates: dict[str, bytes],
                         independent_certificate_pins: dict[str, str]) -> dict:
    for value in (independent_participation_digest, independent_coverage_digest):
        check_hex(value)
    if type(raw) is not bytes or not raw or len(raw) > MAX_BYTES or digest(raw) != independent_participation_digest:
        raise EvidenceRejected("participation manifest not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical participation manifest")
    validated = verify_coverage(
        coverage, independent_coverage_digest,
        v132_zip, v132_verification_args, original_source_descriptors,
        trusted_genesis, pinned_genesis_digest,
        pinned_transition_head, pinned_transition_count,
        certificates, independent_certificate_pins)
    index = validated["source_index"]
    if (type(doc["source_index"]) is not int or doc["source_index"] != index):
        raise EvidenceRejected("wrong historical signature source")
    active = _governance_roster_at_epoch(
        v132_zip, trusted_genesis, pinned_genesis_digest,
        pinned_transition_head, pinned_transition_count, index + 1)
    signatures = doc["signatures"]
    if type(signatures) is not dict or len(signatures) != 2:
        raise EvidenceRejected("participation governor quorum incomplete")
    approved = {}
    for identity in signatures:
        if type(identity) is not str or identity not in active:
            raise EvidenceRejected("revoked or unauthorized participation governor")
        approved[identity] = active[identity]
    expected = _body(
        digest(v132_zip), independent_coverage_digest,
        original_source_descriptors[index], index, v132_zip, approved)
    if {key: value for key, value in doc.items() if key != "signatures"} != expected:
        raise EvidenceRejected("historical signed participation differs from original proof")
    for identity, key in approved.items():
        try:
            signature = _signature_bytes(signatures[identity])
            key.verify(signature, serialize(expected))
        except InvalidSignature as exc:
            raise EvidenceRejected("forged historical participation governor") from exc
    return {"status": "VERIFIED_PINNED_ACTUAL_HISTORIC_SIGNATURE_PARTICIPATION",
            "source_index": index, "signatures": len(expected["participation"]),
            "v132_digest": digest(v132_zip),
            "participation_digest": independent_participation_digest,
            "decision": "HOLD", "authorization": "DENY"}
