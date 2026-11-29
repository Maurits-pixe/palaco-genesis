"""PALACO Bluetooth v7.7: read-only journal publication reconciliation.

A fully verified local v7.6 journal can be one record ahead of an independently
retained external anchor. Two independent, caller-pinned Ed25519 custodians
must acknowledge EXACTLY that last record. All available receipts are checked;
a conflicting third receipt vetoes the quorum. No actual external publication,
automatic repair, authority grant, or real Bluetooth transfer.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_custody_journal_v76 import ZERO, connect, replay, sha

PROTOCOL = "PALACO-BT-CI-JOURNAL-PUBLICATION-V1"
FIELDS = {"version", "ordinal", "generation", "previous_digest",
          "latest_digest", "custodian_id", "decision", "authorization", "signature"}


def body(ordinal: int, generation: int, previous: str, latest: str,
         signer: Ed25519PublicKey) -> dict:
    if (type(ordinal) is not int or ordinal < 1
            or type(generation) is not int or generation < 1):
        raise EvidenceRejected("invalid journal publication position")
    check_hex(previous)
    check_hex(latest)
    if latest == previous:
        raise EvidenceRejected("nonadvancing journal publication")
    return {"version": PROTOCOL, "ordinal": ordinal, "generation": generation,
            "previous_digest": previous, "latest_digest": latest,
            "custodian_id": public_id(signer),
            "decision": "HOLD", "authorization": "DENY"}


def sign(ordinal: int, generation: int, previous: str, latest: str,
         signer: Ed25519PrivateKey) -> bytes:
    payload = body(ordinal, generation, previous, latest, signer.public_key())
    return serialize({**payload, "signature": base64.b64encode(
        signer.sign(serialize(payload))).decode("ascii")})


def verify_receipts(ordinal: int, generation: int, previous: str, latest: str,
                    receipts: list[bytes],
                    pinned: dict[str, Ed25519PublicKey]) -> None:
    if (type(pinned) is not dict or len(pinned) != 3
            or any(public_id(key) != name for name, key in pinned.items())):
        raise EvidenceRejected("invalid independently pinned publication roster")
    if type(receipts) is not list or not 2 <= len(receipts) <= 3:
        raise EvidenceRejected("publication quorum incomplete")
    seen = set()
    for raw in receipts:
        if type(raw) is not bytes:
            raise EvidenceRejected("invalid receipt bytes")
        doc = strictly_parse(raw, FIELDS)
        identity = doc["custodian_id"]
        if type(identity) is not str or identity not in pinned or identity in seen:
            raise EvidenceRejected("duplicate or untrusted publication signer")
        expected = body(ordinal, generation, previous, latest, pinned[identity])
        if {k: v for k, v in doc.items() if k != "signature"} != expected:
            raise EvidenceRejected("conflicting publication acknowledgement")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid signature")
            sig = base64.b64decode(doc["signature"], validate=True)
            if len(sig) != 64:
                raise ValueError("invalid signature length")
            pinned[identity].verify(sig, serialize(expected))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise EvidenceRejected("publication signature invalid") from exc
        seen.add(identity)


def inspect(journal: Path, external_latest: str,
            pinned_custodians: dict[str, Ed25519PublicKey],
            publication_receipts: list[bytes],
            pinned_publishers: dict[str, Ed25519PublicKey]) -> dict:
    """Return evidence status, NEVER authorization or a storage mutation."""
    check_hex(external_latest)
    with closing(connect(journal)) as con:
        con.execute("BEGIN")
        last = con.execute(
            "SELECT ordinal,predecessor,payload,digest FROM entries "
            "ORDER BY ordinal DESC LIMIT 1").fetchone()
        local_digest = last[3] if last is not None else ZERO
        local = replay(con, local_digest, pinned_custodians)
        if local_digest == external_latest:
            if publication_receipts:
                raise EvidenceRejected("unexpected receipts for anchored journal")
            con.execute("COMMIT")
            return {"status": "ANCHORED", "ordinal": local["ordinal"],
                    "latest_digest": local_digest,
                    "decision": "HOLD", "authorization": "DENY"}
        if last is None:
            raise EvidenceRejected("genesis journal anchor mismatch")
        ordinal, predecessor, raw, recorded = last
        if (type(ordinal) is not int or ordinal != local["ordinal"]
                or sha(raw) != recorded or external_latest != predecessor):
            raise EvidenceRejected("unrecognized fork or multi-step publication gap")
        doc = strictly_parse(raw, {
            "version", "ordinal", "previous_journal_digest", "generation",
            "previous_digest", "successor_digest", "sequence", "head",
            "root_id", "receipts", "decision", "authorization"})
        verify_receipts(ordinal, doc["generation"], predecessor, recorded,
                        publication_receipts, pinned_publishers)
        con.execute("COMMIT")
        return {"status": "PENDING_EXTERNAL_PUBLICATION", "ordinal": ordinal,
                "generation": doc["generation"], "previous_digest": predecessor, "latest_digest": recorded,
                "decision": "HOLD", "authorization": "DENY"}
