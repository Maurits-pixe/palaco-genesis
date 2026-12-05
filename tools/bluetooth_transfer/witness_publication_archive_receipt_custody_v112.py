"""PALACO Bluetooth v11.2: independent signed local custody inspection of v11.1 segments.

Each custodian signs a fresh externally supplied challenge, an exact root SHA-256,
and an ordered digest inventory checked against file bytes at inspection time.
Two distinct independently pinned custodians are required. A custodian can sign
without retaining data afterwards; therefore this is NOT persistent availability,
off-device custody, secure time or proof of a physical device.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_segmented_v111 import (
    inspect as inspect_history, MAX_ROOT_BYTES, MAX_SEGMENT_BYTES, segment_name
)

VERSION = "PALACO-BT-CI-SEGMENT-CUSTODY-CHALLENGE-V1"
FIELDS = {"version", "challenge", "root_sha256", "history_head",
          "inventory", "custodian_id", "decision", "authorization", "signature"}
MAX_RECEIPT_BYTES = 131072
MAX_SEGMENTS = 313


def inventory(directory: Path) -> tuple[str, list[dict]]:
    if directory.is_symlink() or not directory.is_dir():
        raise EvidenceRejected("unsafe custody directory")
    root = directory / "manifest.json"
    if root.is_symlink() or not root.is_file() or root.stat().st_size > MAX_ROOT_BYTES:
        raise EvidenceRejected("unsafe custody root")
    raw_root = root.read_bytes()
    if not raw_root or len(raw_root) > MAX_ROOT_BYTES:
        raise EvidenceRejected("invalid custody manifest length")
    root_sha = digest(raw_root)
    entries = []
    for path in directory.iterdir():
        if path.name == "manifest.json":
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SEGMENT_BYTES:
            raise EvidenceRejected("unsafe custody segment")
        entries.append(path)
    entries.sort(key=lambda p: p.name)
    if len(entries) > MAX_SEGMENTS:
        raise EvidenceRejected("custody segment count exceeded")
    files = []
    for index, path in enumerate(entries, 1):
        if path.name != segment_name(index):
            raise EvidenceRejected("custody inventory contains gaps or extra files")
        content = path.read_bytes()
        if not content or len(content) > MAX_SEGMENT_BYTES:
            raise EvidenceRejected("custody file invalid")
        files.append({"name": path.name, "sha256": digest(content),
                      "size": len(content)})
    return root_sha, files


def _body(challenge: str, root_sha: str, head: str,
          files: list[dict], custodian: Ed25519PublicKey) -> dict:
    check_hex(challenge)
    check_hex(head)
    return {"version": VERSION, "challenge": challenge,
            "root_sha256": root_sha, "history_head": head,
            "inventory": files, "custodian_id": public_id(custodian),
            "decision": "HOLD", "authorization": "DENY"}


def attest(directory: Path, challenge: str, independently_pinned_head: str,
           exporter: Ed25519PublicKey,
           recipients: dict[str, Ed25519PublicKey],
           custodian: Ed25519PrivateKey) -> bytes:
    # Must actually read all files and verify every historical receiver signature
    # before claiming local access to these exact bytes.
    inspect_history(directory, independently_pinned_head, exporter, recipients)
    root, files = inventory(directory)
    body = _body(challenge, root, independently_pinned_head,
                 files, custodian.public_key())
    receipt = serialize({**body, "signature": base64.b64encode(
        custodian.sign(serialize(body))).decode("ascii")})
    if len(receipt) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("custody receipt outside size bound")
    return receipt


def verify(directory: Path, receipts: list[bytes], challenge: str,
           independently_pinned_head: str,
           independent_exporter: Ed25519PublicKey,
           recipients: dict[str, Ed25519PublicKey],
           trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    if (type(receipts) is not list or len(receipts) != 2
            or type(trusted_custodians) is not dict
            or len(trusted_custodians) < 2):
        raise EvidenceRejected("two separate custody receipts and trust keys required")
    if any(public_id(k) != name for name, k in trusted_custodians.items()):
        raise EvidenceRejected("invalid external custody key roster")
    result = inspect_history(directory, independently_pinned_head,
                             independent_exporter, recipients)
    root, files = inventory(directory)
    identities = set()
    for raw in receipts:
        if type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT_BYTES:
            raise EvidenceRejected("oversize or invalid signed custody receipt")
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical custody receipt")
        identity = doc["custodian_id"]
        if type(identity) is not str or identity not in trusted_custodians or identity in identities:
            raise EvidenceRejected("duplicate or untrusted custody signer")
        key = trusted_custodians[identity]
        expected = _body(challenge, root, independently_pinned_head, files, key)
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("custody challenge, bytes or history mismatch")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("nontext signature")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("wrong signature size")
            key.verify(signature, serialize(expected))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("custodian signature rejected") from exc
        identities.add(identity)
    return {"status": "VERIFIED_LOCAL_TWO_CUSTODIAN_INSPECTION",
            "custodians": len(identities), "segments": result["segments"],
            "latest_digest": independently_pinned_head,
            "decision": "HOLD", "authorization": "DENY"}
