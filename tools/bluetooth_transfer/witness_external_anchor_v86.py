"""PALACO Bluetooth v8.6: read-only external anchor succession review.

A caller supplies an externally retained high-watermark (sequence and digest),
plus Ed25519 attestations from a separately pinned 3-key reviewer roster.
Every provided attestation is validated, including conflicting third votes.

A local v8.5 receipt-history may match the external anchor or be exactly ONE
record ahead. The latter requires a second, independently signed *pending*
successor package. PENDING means evidence for external publication review,
not proof that independent storage accepted the successor.

There are no writes, remote APIs, BLE transport, or authorization changes:
GO-13 HOLD / DENY always. Caller must independently secure the original
external anchor and signer roster; signatures alone do not prove remote custody.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_archive_custody_lineage_v85 import connect, replay

VERSION = "PALACO-BT-CI-EXTERNAL-ANCHOR-SUCCESSION-V1"
FIELDS = {"version", "stage", "sequence", "previous_digest",
          "latest_digest", "signer_id", "decision", "authorization", "signature"}
STAGES = {"ANCHORED", "PENDING_EXTERNAL_PUBLICATION"}


def claim(stage: str, sequence: int, previous: str, latest: str,
          signer: Ed25519PublicKey) -> dict:
    if stage not in STAGES:
        raise EvidenceRejected("unsupported anchor-review stage")
    if type(sequence) is not int or sequence < 0 or sequence > 10000:
        raise EvidenceRejected("anchor sequence invalid")
    check_hex(previous)
    check_hex(latest)
    if sequence == 0:
        if previous != ZERO or latest != ZERO or stage != "ANCHORED":
            raise EvidenceRejected("invalid genesis anchor")
    elif previous == latest:
        raise EvidenceRejected("nonadvancing anchor succession")
    if stage == "PENDING_EXTERNAL_PUBLICATION" and sequence < 1:
        raise EvidenceRejected("pending genesis forbidden")
    return {"version": VERSION, "stage": stage, "sequence": sequence,
            "previous_digest": previous, "latest_digest": latest,
            "signer_id": public_id(signer),
            "decision": "HOLD", "authorization": "DENY"}


def sign(stage: str, sequence: int, previous: str, latest: str,
         signer: Ed25519PrivateKey) -> bytes:
    message = claim(stage, sequence, previous, latest, signer.public_key())
    return serialize({**message, "signature": base64.b64encode(
        signer.sign(serialize(message))).decode("ascii")})


def verify_quorum(stage: str, sequence: int, previous: str, latest: str,
                  receipts: list[bytes],
                  pinned: dict[str, Ed25519PublicKey]) -> None:
    if (type(pinned) is not dict or len(pinned) != 3
            or any(public_id(key) != identity for identity, key in pinned.items())):
        raise EvidenceRejected("three independently pinned anchor signers required")
    if type(receipts) is not list or not 2 <= len(receipts) <= 3:
        raise EvidenceRejected("anchor attestation quorum incomplete")
    seen: set[str] = set()
    for raw in receipts:
        if type(raw) is not bytes:
            raise EvidenceRejected("anchor attestation must be bytes")
        doc = strictly_parse(raw, FIELDS)
        signer_id = doc["signer_id"]
        if (type(signer_id) is not str or signer_id not in pinned
                or signer_id in seen or serialize(doc) != raw):
            raise EvidenceRejected("duplicate, unknown or noncanonical anchor signer")
        message = claim(stage, sequence, previous, latest, pinned[signer_id])
        if {key: val for key, val in doc.items() if key != "signature"} != message:
            raise EvidenceRejected("conflicting anchor succession attestation")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid signature type")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature length")
            pinned[signer_id].verify(signature, serialize(message))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("anchor attestation signature invalid") from exc
        seen.add(signer_id)


def inspect(journal: Path, independently_pinned_sequence: int,
            independently_pinned_head: str,
            independently_pinned_previous: str,
            anchored_receipts: list[bytes],
            pending_receipts: list[bytes],
            pinned_custodians: dict[str, Ed25519PublicKey],
            pinned_anchor_signers: dict[str, Ed25519PublicKey]) -> dict:
    """No writes. Returns evidence status, always decision HOLD and DENY."""
    if type(independently_pinned_sequence) is not int:
        raise EvidenceRejected("independently pinned sequence required")
    verify_quorum("ANCHORED", independently_pinned_sequence,
                  independently_pinned_previous, independently_pinned_head,
                  anchored_receipts, pinned_anchor_signers)
    with closing(connect(journal)) as con:
        con.execute("BEGIN")
        last = con.execute(
            "SELECT sequence,previous_digest,event_digest "
            "FROM archive_custody_lineage ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        local_head = last[2] if last is not None else ZERO
        local = replay(con, local_head, pinned_custodians)
        if (local["sequence"] == independently_pinned_sequence
                and local_head == independently_pinned_head):
            if pending_receipts:
                raise EvidenceRejected("unexpected pending votes for already anchored history")
            con.execute("COMMIT")
            return {"status": "ANCHORED", "sequence": local["sequence"],
                    "latest_digest": local_head, "decision": "HOLD",
                    "authorization": "DENY"}
        if (last is None or type(last[0]) is not int
                or local["sequence"] != independently_pinned_sequence + 1
                or last[1] != independently_pinned_head):
            raise EvidenceRejected("stale anchor, missing succession or conflicting fork")
        verify_quorum("PENDING_EXTERNAL_PUBLICATION", local["sequence"],
                      independently_pinned_head, local_head,
                      pending_receipts, pinned_anchor_signers)
        con.execute("COMMIT")
        return {"status": "PENDING_EXTERNAL_PUBLICATION",
                "sequence": local["sequence"],
                "previous_digest": independently_pinned_head,
                "latest_digest": local_head,
                "decision": "HOLD", "authorization": "DENY"}
