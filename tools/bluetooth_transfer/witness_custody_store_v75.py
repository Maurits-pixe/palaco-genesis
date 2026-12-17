"""PALACO Bluetooth v7.5: isolated receipt custody and conflict-aware recovery.

Three caller-chosen local storage roots simulate separately operated custody
sites. Receipt keys must be pinned independently. The scanner rejects every
conflicting receipt, including a third non-quorum witness; a majority cannot
silence contrary evidence. All outcomes remain HOLD/DENY. Local directories
are NOT proof of independent off-machine custody or durable replication.
"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, strictly_parse, serialize
from witness_recovery_v74 import (
    FIELDS, verify_receipts, inspect_recovery,
)

RECEIPT_FILENAME = "checkpoint-receipt.json"
LIMIT = 8192


def validate_roots(roots: tuple[Path, Path, Path]) -> None:
    if type(roots) is not tuple or len(roots) != 3:
        raise EvidenceRejected("three custody roots required")
    paths = [Path(path) for path in roots]
    if len({str(p.resolve()) for p in paths}) != 3:
        raise EvidenceRejected("custody roots must differ")
    for path in paths:
        if path.is_symlink() or not path.is_dir():
            raise EvidenceRejected("missing or unsafe custody root")
        if path.parent.is_symlink():
            raise EvidenceRejected("unsafe custody parent")
        receipt = path / RECEIPT_FILENAME
        if receipt.is_symlink():
            raise EvidenceRejected("unsafe custody receipt")


def deposit(root: Path, signed_receipt: bytes) -> None:
    """Create-once local simulation; no replacement or acknowledgement claim."""
    if root.is_symlink() or not root.is_dir():
        raise EvidenceRejected("custody root unavailable")
    if type(signed_receipt) is not bytes or not (0 < len(signed_receipt) <= LIMIT):
        raise EvidenceRejected("invalid custody receipt bytes")
    if serialize(strictly_parse(signed_receipt, FIELDS)) != signed_receipt:
        raise EvidenceRejected("noncanonical custody receipt")
    path = root / RECEIPT_FILENAME
    if path.exists() or path.is_symlink():
        raise EvidenceRejected("custody receipt already exists")
    with path.open("xb") as handle:
        handle.write(signed_receipt)
        handle.flush()
        os.fsync(handle.fileno())


def collect(roots: tuple[Path, Path, Path],
            pinned: dict[str, Ed25519PublicKey]) -> list[bytes]:
    validate_roots(roots)
    if (type(pinned) is not dict or len(pinned) != 3
            or any(public_id(key) != identity for identity, key in pinned.items())):
        raise EvidenceRejected("untrusted custody roster")
    collected = []
    seen = set()
    for root in roots:
        file = root / RECEIPT_FILENAME
        if any(item.name != RECEIPT_FILENAME for item in root.iterdir()):
            raise EvidenceRejected("unexpected custody component")
        if not file.exists():
            continue
        if file.is_symlink() or not file.is_file() or file.stat().st_size > LIMIT:
            raise EvidenceRejected("unsafe custody receipt")
        raw = file.read_bytes()
        doc = strictly_parse(raw, FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical stored receipt")
        identity = doc["custodian_id"]
        if type(identity) is not str or identity not in pinned or identity in seen:
            raise EvidenceRejected("untrusted or duplicate custody identity")
        seen.add(identity)
        collected.append(raw)
    if len(collected) < 2:
        raise EvidenceRejected("isolated custody quorum incomplete")
    return collected


def inspect(register: Path, checkpoint_signer: Ed25519PublicKey,
            genesis_digest: str, external_latest_digest: str,
            roots: tuple[Path, Path, Path],
            pinned: dict[str, Ed25519PublicKey]) -> dict:
    # Collect every available receipt, not merely the first two. v7.4
    # requires every collected receipt to bind the SAME checkpoint head.
    received = collect(roots, pinned)
    result = inspect_recovery(register, checkpoint_signer, genesis_digest,
                              external_latest_digest, received, pinned)
    if result["status"] != "PENDING_EXTERNAL_PUBLICATION":
        raise EvidenceRejected("custody receipts cannot authorize an anchored state")
    return result
