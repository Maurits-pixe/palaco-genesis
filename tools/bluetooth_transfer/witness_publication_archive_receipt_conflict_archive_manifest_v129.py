"""PALACO Bluetooth v12.9: dual-custodian complete archive manifest.

Read-only, deny-only snapshot evidence. Every file's exact SHA-256 and size
is signed together with the independently replayed v12.8 high-water count,
head, and latest v12.7 checkpoint. Verification requires independent external
manifest pin and trusted custodian keys; archive copies can only be compared
after *separate* verification. This does not prove remote physical custody.
GO-13 HOLD/DENY. No merge or production rollout.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_conflict_archive_succession_v128 import inspect as inspect_succession

VERSION = "PALACO-BT-CI-CONFLICT-ARCHIVE-MANIFEST-V1"
FIELDS = {"version", "nonce", "count", "succession_head",
          "latest_checkpoint", "files", "custodian_ids",
          "decision", "authorization", "signatures"}
MAX_FILES = 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 262144
MAX_NAME_BYTES = 240


def _inventory(files: dict[str, bytes]) -> list[dict]:
    if type(files) is not dict or not 1 <= len(files) <= MAX_FILES:
        raise EvidenceRejected("archive must contain bounded file evidence")
    entries = []
    for name in sorted(files):
        raw = files[name]
        if (type(name) is not str or not name or len(name.encode("utf-8")) > MAX_NAME_BYTES
                or name in (".", "..") or name.startswith(".")
                or "/" in name or "\\" in name or "\x00" in name
                or type(raw) is not bytes or len(raw) > MAX_FILE_BYTES):
            raise EvidenceRejected("unsafe archive filename or file bytes")
        entries.append({"name": name, "bytes": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest()})
    return entries


def _require_complete_source_archive(journal: Path, sources: list[dict],
                                     files: dict[str, bytes]) -> None:
    """Fail closed if any essential original file is absent or substituted."""
    if type(files) is not dict or type(sources) is not list:
        raise EvidenceRejected("archive sources or file map invalid")
    expected = {"succession.sqlite"}
    for index, source in enumerate(sources, 1):
        name = f"checkpoint-{index:06d}.json"
        expected.add(name)
        if (type(source) is not dict or type(source.get("checkpoint")) is not bytes
                or files.get(name) != source["checkpoint"]):
            raise EvidenceRejected("original signed archive checkpoint missing or altered")
    if (set(files) != expected or type(files.get("succession.sqlite")) is not bytes
            or not journal.is_file() or journal.is_symlink()
            or files["succession.sqlite"] != journal.read_bytes()):
        raise EvidenceRejected("complete journal snapshot or exact archive inventory missing")


def _body(nonce: str, inspected: dict, files: dict[str, bytes],
          custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    if (type(custodians) is not dict or len(custodians) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or public_id(key) != identity for identity, key in custodians.items())):
        raise EvidenceRejected("two separate externally trusted custodians required")
    if type(inspected["entries"]) is not int or inspected["entries"] < 1:
        raise EvidenceRejected("empty succession cannot produce archive manifest")
    check_hex(inspected["latest_digest"])
    check_hex(inspected["latest_checkpoint"])
    return {"version": VERSION, "nonce": nonce,
            "count": inspected["entries"],
            "succession_head": inspected["latest_digest"],
            "latest_checkpoint": inspected["latest_checkpoint"],
            "files": _inventory(files),
            "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def create_manifest(journal: Path, independently_pinned_head: str,
                    independently_pinned_count: int,
                    independent_sources: list[dict],
                    files: dict[str, bytes], nonce: str,
                    custodians: tuple[Ed25519PrivateKey,
                                      Ed25519PrivateKey]) -> bytes:
    if type(custodians) is not tuple or len(custodians) != 2:
        raise EvidenceRejected("two separate manifest signer keys required")
    roster = {public_id(key.public_key()): key.public_key() for key in custodians}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate manifest custodian")
    checked = inspect_succession(
        journal, independently_pinned_head, independently_pinned_count,
        independent_sources)
    _require_complete_source_archive(journal, independent_sources, files)
    body = _body(nonce, checked, files, roster)
    sigs = {public_id(key.public_key()):
            base64.b64encode(key.sign(serialize(body))).decode("ascii")
            for key in custodians}
    raw = serialize({**body, "signatures": sigs})
    if len(raw) > MAX_MANIFEST_BYTES:
        raise EvidenceRejected("oversized signed archive manifest")
    return raw


def verify_manifest(raw: bytes, journal: Path, independently_pinned_head: str,
                    independently_pinned_count: int,
                    independent_sources: list[dict],
                    files: dict[str, bytes], nonce: str,
                    independently_trusted_custodians: dict[str, Ed25519PublicKey],
                    independently_pinned_manifest_digest: str) -> dict:
    check_hex(independently_pinned_manifest_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_MANIFEST_BYTES
            or digest(raw) != independently_pinned_manifest_digest):
        raise EvidenceRejected("archive manifest not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical archive manifest")
    checked = inspect_succession(
        journal, independently_pinned_head, independently_pinned_count,
        independent_sources)
    _require_complete_source_archive(journal, independent_sources, files)
    body = _body(nonce, checked, files, independently_trusted_custodians)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("archive file set or checkpoint evidence diverges")
    sigs = doc["signatures"]
    if type(sigs) is not dict or set(sigs) != set(independently_trusted_custodians):
        raise EvidenceRejected("missing or duplicate archive custody signatures")
    for identity, key in independently_trusted_custodians.items():
        try:
            if type(sigs[identity]) is not str:
                raise ValueError("invalid signature representation")
            signature = base64.b64decode(sigs[identity], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid Ed25519 signature size")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("signed archive custody manifest invalid") from exc
    return {"status": "VERIFIED_PINNED_CONFLICT_ARCHIVE_MANIFEST",
            "manifest_digest": independently_pinned_manifest_digest,
            "succession_head": checked["latest_digest"],
            "latest_checkpoint": checked["latest_checkpoint"],
            "count": checked["entries"], "file_count": len(files),
            "decision": "HOLD", "authorization": "DENY"}


def compare_verified_copies(a: dict, b: dict) -> dict:
    """Only compare previously verified outputs; do not authenticate dictionaries."""
    fields = {"status", "manifest_digest", "succession_head",
              "latest_checkpoint", "count", "file_count",
              "decision", "authorization"}
    for x in (a, b):
        if (type(x) is not dict or set(x) != fields
                or x["status"] != "VERIFIED_PINNED_CONFLICT_ARCHIVE_MANIFEST"
                or x["decision"] != "HOLD" or x["authorization"] != "DENY"
                or type(x["count"]) is not int or type(x["file_count"]) is not int):
            raise EvidenceRejected("not a verified archive result")
        for field in ("manifest_digest", "succession_head", "latest_checkpoint"):
            check_hex(x[field])
    classification = ("MATCHING_PINNED_MANIFESTS"
                      if (a["manifest_digest"] == b["manifest_digest"]
                          and a["succession_head"] == b["succession_head"]
                          and a["count"] == b["count"])
                      else "DIVERGENT_PINNED_ARCHIVE_COPIES")
    return {"classification": classification,
            "decision": "HOLD", "authorization": "DENY"}
