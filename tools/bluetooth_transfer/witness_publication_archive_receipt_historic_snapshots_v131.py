"""PALACO Bluetooth v13.1 — signed supplementary historical SQLite snapshots.

Wraps the verified v13.0 ZIP with every SQLite Path referenced recursively by
the historical evidence graph. The original source graph (including trusted
historical Ed25519 keys and approvals) must still be independently supplied,
but the *files* can be reconstructed without the sender's original paths.
Every snapshot has a separately pinned SHA-256; a dual-custodian signature
binds the whole portable package. No remote custody or trust activation.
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
from witness_publication_archive_receipt_transfer_bundle_v130 import (
    ZIP_TIMESTAMP, verify_bundle as verify_inner,
)

VERSION = "PALACO-BT-CI-PORTABLE-HISTORICAL-SNAPSHOT-BUNDLE-V1"
FIELDS = {"version", "nonce", "v130_digest", "snapshots", "custodian_ids",
          "decision", "authorization", "signatures"}
MAX_SNAPSHOTS = 256
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_HEADER_BYTES = 131072
MAX_DEPTH = 32


def _walk(value: object, depth: int = 0, active: frozenset[int] = frozenset()):
    if depth > MAX_DEPTH:
        raise EvidenceRejected("historical source graph too deep")
    if isinstance(value, Path):
        yield value
    elif type(value) is dict or type(value) is list or type(value) is tuple:
        if id(value) in active:
            raise EvidenceRejected("cyclic historical source evidence graph")
        seen = active | {id(value)}
        children = ([value[key] for key in sorted(value)]
                    if type(value) is dict else value)
        for child in children:
            yield from _walk(child, depth + 1, seen)


def _paths(sources: list[dict]) -> list[Path]:
    if type(sources) is not list:
        raise EvidenceRejected("historical original source list required")
    found = {}
    for value in _walk(sources):
        key = str(value)
        if key not in found:
            found[key] = value
    if not 1 <= len(found) <= MAX_SNAPSHOTS:
        raise EvidenceRejected("missing or excessive historical SQLite snapshots")
    return list(found.values())


def _snapshot_members(sources: list[dict]) -> dict[str, bytes]:
    result = {}
    for index, path in enumerate(_paths(sources), 1):
        if path.is_symlink() or not path.is_file() or path.suffix != ".sqlite":
            raise EvidenceRejected("historical SQLite snapshot missing or unsafe")
        if path.stat().st_size > MAX_SNAPSHOT_BYTES:
            raise EvidenceRejected("historical source snapshot exceeds size limit")
        blob = path.read_bytes()
        if not blob.startswith(b"SQLite format 3\x00") or len(blob) > MAX_SNAPSHOT_BYTES:
            raise EvidenceRejected("historical source is not a bounded SQLite snapshot")
        result[f"snapshots/{index:06d}.sqlite"] = blob
    return result


def _inventory(blobs: dict[str, bytes]) -> list[dict]:
    return [{"name": name, "bytes": len(blobs[name]),
             "sha256": digest(blobs[name])} for name in sorted(blobs)]


def _body(nonce: str, inner: bytes, snapshots: dict[str, bytes],
          custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    if (type(inner) is not bytes or not inner
            or type(snapshots) is not dict
            or not 1 <= len(snapshots) <= MAX_SNAPSHOTS
            or type(custodians) is not dict or len(custodians) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or identity != public_id(key) for identity, key in custodians.items())):
        raise EvidenceRejected("invalid independent history package custody")
    return {"version": VERSION, "nonce": nonce, "v130_digest": digest(inner),
            "snapshots": _inventory(snapshots), "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def _zip(members: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED,
                         allowZip64=False) as archive:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
            entry.compress_type = zipfile.ZIP_STORED
            entry.create_system = 3
            entry.external_attr = (0o100600 << 16)
            archive.writestr(entry, members[name])
    data = output.getvalue()
    if len(data) > MAX_BUNDLE_BYTES:
        raise EvidenceRejected("historic snapshot transport exceeds size limit")
    return data


def create_bundle(original_v130: bytes, original_sources: list[dict],
                  nonce: str,
                  custodians: tuple[Ed25519PrivateKey,
                                    Ed25519PrivateKey]) -> bytes:
    if type(custodians) is not tuple or len(custodians) != 2:
        raise EvidenceRejected("two historical snapshot signers required")
    roster = {public_id(key.public_key()): key.public_key() for key in custodians}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate historical snapshot signer")
    snapshots = _snapshot_members(original_sources)
    body = _body(nonce, original_v130, snapshots, roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in custodians}
    header = serialize({**body, "signatures": signatures})
    if len(header) > MAX_HEADER_BYTES:
        raise EvidenceRejected("historical snapshot manifest too large")
    return _zip({"bundle-v130.zip": original_v130, "bundle-v131.json": header,
                 **snapshots})


def _decode(raw: bytes) -> dict[str, bytes]:
    if type(raw) is not bytes or not raw or len(raw) > MAX_BUNDLE_BYTES:
        raise EvidenceRejected("invalid historical snapshot bundle")
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            entries = archive.infolist()
            if (not 3 <= len(entries) <= MAX_SNAPSHOTS + 2
                    or len({entry.filename for entry in entries}) != len(entries)):
                raise EvidenceRejected("duplicate or excessive historical ZIP members")
            files = {}
            for entry in entries:
                name = entry.filename
                if (entry.is_dir() or entry.flag_bits & 1
                        or entry.compress_type != zipfile.ZIP_STORED
                        or entry.file_size != entry.compress_size
                        or entry.file_size > MAX_SNAPSHOT_BYTES
                        or name not in ("bundle-v130.zip", "bundle-v131.json")
                        and not (name.startswith("snapshots/")
                                 and len(name) == len("snapshots/000001.sqlite")
                                 and name[len("snapshots/"):-len(".sqlite")].isdigit()
                                 and name.endswith(".sqlite"))):
                    raise EvidenceRejected("unsafe historical source ZIP member")
                files[name] = archive.read(entry)
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile) as exc:
        raise EvidenceRejected("historical snapshot transport ZIP invalid") from exc
    if "bundle-v130.zip" not in files or "bundle-v131.json" not in files:
        raise EvidenceRejected("historic signed header or v13.0 source absent")
    return files


def _replace_paths(value: object, replacements: dict[str, Path],
                   depth: int = 0, active: frozenset[int] = frozenset()):
    if depth > MAX_DEPTH:
        raise EvidenceRejected("historical source graph too deep")
    if isinstance(value, Path):
        try:
            return replacements[str(value)]
        except KeyError as exc:
            raise EvidenceRejected("unpackaged historical source path") from exc
    if type(value) in (dict, list, tuple):
        if id(value) in active:
            raise EvidenceRejected("cyclic historical source evidence graph")
        seen = active | {id(value)}
        if type(value) is dict:
            return {key: _replace_paths(item, replacements, depth + 1, seen)
                    for key, item in value.items()}
        items = [_replace_paths(item, replacements, depth + 1, seen) for item in value]
        return tuple(items) if type(value) is tuple else items
    return value


def verify_bundle(raw: bytes, independently_pinned_v131_digest: str,
                  independently_pinned_v130_digest: str,
                  independently_pinned_snapshot_digests: dict[str, str],
                  original_source_descriptors: list[dict],
                  nonce: str,
                  independently_trusted_v131_custodians:
                      dict[str, Ed25519PublicKey],
                  v130_verification_args: dict) -> dict:
    """v130_verification_args: all exact verify_bundle arguments except raw,
    independently_pinned_bundle_digest, independently_sourced_history.
    Never supply a computed local hash as an 'independent' trust pin.
    """
    check_hex(independently_pinned_v131_digest)
    check_hex(independently_pinned_v130_digest)
    if digest(raw) != independently_pinned_v131_digest:
        raise EvidenceRejected("outer historical bundle independent pin mismatch")
    files = _decode(raw)
    header = files.pop("bundle-v131.json")
    inner = files.pop("bundle-v130.zip")
    if len(header) > MAX_HEADER_BYTES or digest(inner) != independently_pinned_v130_digest:
        raise EvidenceRejected("historic signed header or independently pinned v13.0 mismatch")
    doc = strictly_parse(header, FIELDS)
    if serialize(doc) != header:
        raise EvidenceRejected("noncanonical historical snapshot header")
    paths = _paths(original_source_descriptors)
    expected_names = {f"snapshots/{i:06d}.sqlite" for i in range(1, len(paths) + 1)}
    if (set(files) != expected_names
            or type(independently_pinned_snapshot_digests) is not dict
            or set(independently_pinned_snapshot_digests) != expected_names):
        raise EvidenceRejected("missing, extra or independently unpinned historical snapshots")
    for name in sorted(expected_names):
        check_hex(independently_pinned_snapshot_digests[name])
        if (digest(files[name]) != independently_pinned_snapshot_digests[name]
                or not files[name].startswith(b"SQLite format 3\x00")):
            raise EvidenceRejected("historical SQLite snapshot pin mismatch")
    body = _body(nonce, inner, files, independently_trusted_v131_custodians)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("signed historical snapshot inventory differs")
    sigs = doc["signatures"]
    if type(sigs) is not dict or set(sigs) != set(independently_trusted_v131_custodians):
        raise EvidenceRejected("missing signed historic snapshot receipt")
    for identity, key in independently_trusted_v131_custodians.items():
        try:
            if type(sigs[identity]) is not str:
                raise ValueError("invalid signature encoding")
            signature = base64.b64decode(sigs[identity], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid Ed25519 signature size")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("historic snapshot custodian signature invalid") from exc
    if (type(v130_verification_args) is not dict
            or "independently_sourced_history" in v130_verification_args
            or "independently_pinned_bundle_digest" in v130_verification_args):
        raise EvidenceRejected("unsafe inner verification argument override")
    with tempfile.TemporaryDirectory(prefix="palaco-v131-") as directory:
        replacement = {}
        for i, original in enumerate(paths, 1):
            name = f"snapshots/{i:06d}.sqlite"
            dest = Path(directory) / f"snapshot-{i:06d}.sqlite"
            dest.write_bytes(files[name])
            replacement[str(original)] = dest
        restored = _replace_paths(original_source_descriptors, replacement)
        checked = verify_inner(
            inner, independently_pinned_bundle_digest=independently_pinned_v130_digest,
            independently_sourced_history=restored, **v130_verification_args)
    return {"status": "VERIFIED_PINNED_PORTABLE_HISTORIC_SNAPSHOTS",
            "snapshots": len(paths), "count": checked["count"],
            "v131_digest": independently_pinned_v131_digest,
            "v130_digest": independently_pinned_v130_digest,
            "decision": "HOLD", "authorization": "DENY"}
