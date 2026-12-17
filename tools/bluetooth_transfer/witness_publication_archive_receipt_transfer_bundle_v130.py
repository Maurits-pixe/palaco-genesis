"""PALACO Bluetooth v13.0 — transferable signed conflict-archive evidence ZIP.

The exact v12.9 manifest, its complete archival file set and every original
v12.4 signed conflict-claim pair from each v12.8 source are included in a
canonical reproducible ZIP. Two independent Ed25519 custodians sign a separate
transport inventory that binds every member's size and SHA-256. The receiving
verifier requires independent ZIP and manifest pins, independently trusted
keys and the original source histories, then replays v12.9 against the
extracted SQLite bytes. Nested historical SQLite/roster context is NOT
magically trusted or reconstructed by transport. GO-13 HOLD/DENY only.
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
from witness_publication_archive_receipt_conflict_archive_manifest_v129 import (
    MAX_MANIFEST_BYTES, verify_manifest,
)

VERSION = "PALACO-BT-CI-TRANSFERABLE-CONFLICT-ARCHIVE-BUNDLE-V1"
FIELDS = {"version", "nonce", "v129_manifest_digest", "members",
          "custodian_ids", "decision", "authorization", "signatures"}
MAX_ZIP_BYTES = 16 * 1024 * 1024
MAX_MEMBERS = 2048
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_HEADER_BYTES = 262144
ZIP_TIMESTAMP = (2020, 1, 1, 0, 0, 0)


def _members(manifest: bytes, source_files: dict[str, bytes],
             historical_sources: list[dict]) -> dict[str, bytes]:
    if type(manifest) is not bytes or not manifest or len(manifest) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("signed v12.9 source manifest missing")
    if type(source_files) is not dict or type(historical_sources) is not list:
        raise EvidenceRejected("independent source archive incomplete")
    result = {"manifest-v129.json": manifest}
    for name, value in source_files.items():
        result[name] = value
    # Carry every original conflicting *signed* transition claim.
    for i, historic in enumerate(historical_sources, 1):
        if type(historic) is not dict or type(historic.get("conflicts")) is not list:
            raise EvidenceRejected("historical conflict sources missing")
        for j, conflict in enumerate(historic["conflicts"], 1):
            if type(conflict) is not dict:
                raise EvidenceRejected("historical conflict entry missing")
            for suffix in ("a", "b"):
                original = conflict.get("claim_" + suffix)
                if type(original) is not bytes or not original:
                    raise EvidenceRejected("original signed conflict claim missing")
                result[f"history/{i:06d}/{j:06d}-claim-{suffix}.json"] = original
    return result


def _validate_members(members: dict[str, bytes]) -> list[dict]:
    if type(members) is not dict or not 2 <= len(members) <= MAX_MEMBERS:
        raise EvidenceRejected("invalid transport member count")
    entries = []
    for name in sorted(members):
        raw = members[name]
        if (type(name) is not str or not name or len(name.encode("utf8")) > 250
                or name.startswith("/") or name.startswith(".") or "\\" in name
                or "//" in name or any(part in (".", "..") for part in name.split("/"))
                or "\x00" in name or name == "bundle-v130.json"
                or type(raw) is not bytes or len(raw) > MAX_MEMBER_BYTES):
            raise EvidenceRejected("unsafe or excessive transport member")
        entries.append({"name": name, "bytes": len(raw), "sha256": digest(raw)})
    return entries


def _body(nonce: str, manifest: bytes, members: dict[str, bytes],
          custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    if (type(custodians) is not dict or len(custodians) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in custodians.items())):
        raise EvidenceRejected("two distinct trusted transport custodians required")
    return {"version": VERSION, "nonce": nonce,
            "v129_manifest_digest": digest(manifest),
            "members": _validate_members(members),
            "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def _encode_zip(members: dict[str, bytes]) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED,
                         allowZip64=False) as archive:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
            entry.compress_type = zipfile.ZIP_STORED
            entry.external_attr = (0o100600 << 16)
            entry.create_system = 3
            archive.writestr(entry, members[name])
    result = buffer.getvalue()
    if len(result) > MAX_ZIP_BYTES:
        raise EvidenceRejected("transport ZIP exceeds bounded size")
    return result


def create_bundle(v129_manifest: bytes, core_files: dict[str, bytes],
                  historical_sources: list[dict], nonce: str,
                  custodians: tuple[Ed25519PrivateKey,
                                    Ed25519PrivateKey]) -> bytes:
    if type(custodians) is not tuple or len(custodians) != 2:
        raise EvidenceRejected("two independent bundle signers required")
    roster = {public_id(k.public_key()): k.public_key() for k in custodians}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate transport signers")
    members = _members(v129_manifest, core_files, historical_sources)
    body = _body(nonce, v129_manifest, members, roster)
    signatures = {public_id(k.public_key()):
                  base64.b64encode(k.sign(serialize(body))).decode("ascii")
                  for k in custodians}
    header = serialize({**body, "signatures": signatures})
    if len(header) > MAX_HEADER_BYTES:
        raise EvidenceRejected("transport inventory oversized")
    return _encode_zip({**members, "bundle-v130.json": header})


def _decode_zip(raw: bytes) -> dict[str, bytes]:
    if type(raw) is not bytes or not raw or len(raw) > MAX_ZIP_BYTES:
        raise EvidenceRejected("missing or oversized transfer ZIP")
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            entries = archive.infolist()
            if not 3 <= len(entries) <= MAX_MEMBERS + 1:
                raise EvidenceRejected("transport member count invalid")
            if len({item.filename for item in entries}) != len(entries):
                raise EvidenceRejected("duplicate ZIP member")
            members = {}
            for entry in entries:
                if (entry.is_dir() or entry.flag_bits & 1
                        or entry.compress_type != zipfile.ZIP_STORED
                        or entry.file_size > MAX_MEMBER_BYTES
                        or entry.compress_size != entry.file_size):
                    raise EvidenceRejected("unsafe compressed or encrypted ZIP member")
                members[entry.filename] = archive.read(entry)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, EOFError) as exc:
        raise EvidenceRejected("invalid transferable archive ZIP") from exc
    if "bundle-v130.json" not in members or "manifest-v129.json" not in members:
        raise EvidenceRejected("signed transport inventory or original manifest missing")
    return members


def verify_bundle(raw: bytes, independently_pinned_bundle_digest: str,
                  independently_pinned_manifest_digest: str,
                  independently_trusted_transport_custodians:
                      dict[str, Ed25519PublicKey],
                  independently_trusted_v129_custodians:
                      dict[str, Ed25519PublicKey],
                  independently_pinned_succession_head: str,
                  independently_pinned_succession_count: int,
                  independently_sourced_history: list[dict], nonce: str,
                  v129_nonce: str) -> dict:
    for value in (independently_pinned_bundle_digest,
                  independently_pinned_manifest_digest,
                  independently_pinned_succession_head):
        check_hex(value)
    if digest(raw) != independently_pinned_bundle_digest:
        raise EvidenceRejected("transfer ZIP digest differs from independent pin")
    archive = _decode_zip(raw)
    header = archive.pop("bundle-v130.json")
    if len(header) > MAX_HEADER_BYTES:
        raise EvidenceRejected("transport signed inventory oversized")
    doc = strictly_parse(header, FIELDS)
    if serialize(doc) != header:
        raise EvidenceRejected("noncanonical transport inventory")
    manifest = archive["manifest-v129.json"]
    if digest(manifest) != independently_pinned_manifest_digest:
        raise EvidenceRejected("original source manifest pin mismatch")
    expected = _members(
        manifest, {name: data for name, data in archive.items()
                   if name not in ("manifest-v129.json",)
                   and not name.startswith("history/")},
        independently_sourced_history)
    if set(expected) != set(archive) or any(
            archive[name] != data for name, data in expected.items()):
        raise EvidenceRejected("missing or substituted original historical evidence")
    body = _body(nonce, manifest, archive,
                 independently_trusted_transport_custodians)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("transport inventory not bound to independent evidence")
    sigs = doc["signatures"]
    if type(sigs) is not dict or set(sigs) != set(independently_trusted_transport_custodians):
        raise EvidenceRejected("missing signed transport acknowledgement")
    for identity, key in independently_trusted_transport_custodians.items():
        try:
            if type(sigs[identity]) is not str:
                raise ValueError("signature must be text")
            signature = base64.b64decode(sigs[identity], validate=True)
            if len(signature) != 64:
                raise ValueError("Ed25519 signature length")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("invalid signed transport receipt") from exc
    core_files = {name: data for name, data in archive.items()
                  if name != "manifest-v129.json" and not name.startswith("history/")}
    # Verify the received original SQLite blob, never blindly trust a
    # potentially changed local database from the sender.
    with tempfile.TemporaryDirectory(prefix="palaco-v130-") as directory:
        journal = Path(directory) / "succession.sqlite"
        if "succession.sqlite" not in core_files:
            raise EvidenceRejected("original succession database missing")
        journal.write_bytes(core_files["succession.sqlite"])
        verified = verify_manifest(
            manifest, journal, independently_pinned_succession_head,
            independently_pinned_succession_count, independently_sourced_history,
            core_files, v129_nonce, independently_trusted_v129_custodians,
            independently_pinned_manifest_digest)
    return {"status": "VERIFIED_PINNED_TRANSFERABLE_ARCHIVE_BUNDLE",
            "bundle_digest": independently_pinned_bundle_digest,
            "manifest_digest": independently_pinned_manifest_digest,
            "members": len(archive) + 1,
            "succession_head": verified["succession_head"],
            "count": verified["count"],
            "decision": "HOLD", "authorization": "DENY"}
