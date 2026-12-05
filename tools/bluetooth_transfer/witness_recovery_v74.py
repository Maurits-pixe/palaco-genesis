"""PALACO Bluetooth v7.4: independent custody receipts for interrupted anchor publication.

Read-only reconciliation of a locally signed v7.3 checkpoint chain with an
independently retained external high-water digest. Two of three independently
PINNED Ed25519 receipt keys must acknowledge the exact unpublished local head.
No automatic publication, rollback repair, recovery authorization or BLE.
Even an accepted receipt quorum returns HOLD/DENY only.
"""
from __future__ import annotations

import base64
from contextlib import closing

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_multigeneration_v73 import connect, digest, replay

VERSION = "PALACO-BT-CI-RECOVERY-RECEIPT-V1"
FIELDS = {"version", "generation", "previous_digest", "successor_digest",
          "sequence", "head", "root_id", "custodian_id",
          "decision", "authorization", "signature"}
THRESHOLD = 2
ROSTER_SIZE = 3


def receipt_body(generation: int, previous_digest: str,
                 successor_digest: str, state: dict, custodian_id: str) -> dict:
    if type(generation) is not int or generation < 1:
        raise EvidenceRejected("invalid checkpoint generation")
    for field in (previous_digest, successor_digest, custodian_id):
        check_hex(field)
    if previous_digest == successor_digest:
        raise EvidenceRejected("unchanged checkpoint digest")
    if type(state) is not dict or set(state) != {"sequence", "head", "root_id"}:
        raise EvidenceRejected("invalid checkpoint state")
    if type(state["sequence"]) is not int or state["sequence"] < 2:
        raise EvidenceRejected("invalid sequence")
    check_hex(state["head"])
    check_hex(state["root_id"])
    return {"version": VERSION, "generation": generation,
            "previous_digest": previous_digest,
            "successor_digest": successor_digest, **state,
            "custodian_id": custodian_id, "decision": "HOLD",
            "authorization": "DENY"}


def sign_receipt(generation: int, previous_digest: str,
                 successor_digest: str, state: dict,
                 signer: Ed25519PrivateKey) -> bytes:
    payload = receipt_body(generation, previous_digest, successor_digest,
                           state, public_id(signer.public_key()))
    signature = signer.sign(serialize(payload))
    return serialize({**payload, "signature":
                      base64.b64encode(signature).decode("ascii")})


def verify_receipts(generation: int, previous_digest: str,
                    successor_digest: str, state: dict,
                    receipts: list[bytes],
                    independently_pinned_custodians: dict[str, Ed25519PublicKey]) -> None:
    if (type(independently_pinned_custodians) is not dict
            or len(independently_pinned_custodians) != ROSTER_SIZE
            or any(public_id(key) != identity
                   for identity, key in independently_pinned_custodians.items())):
        raise EvidenceRejected("invalid independently pinned custody roster")
    if type(receipts) is not list or not (THRESHOLD <= len(receipts) <= ROSTER_SIZE):
        raise EvidenceRejected("insufficient or excessive custody receipts")
    seen = set()
    for raw in receipts:
        if type(raw) is not bytes:
            raise EvidenceRejected("invalid custody encoding")
        doc = strictly_parse(raw, FIELDS)
        identity = doc["custodian_id"]
        if (type(identity) is not str or identity not in independently_pinned_custodians
                or identity in seen):
            raise EvidenceRejected("untrusted or repeated custodian")
        payload = receipt_body(generation, previous_digest, successor_digest,
                               state, identity)
        if {k: v for k, v in doc.items() if k != "signature"} != payload:
            raise EvidenceRejected("conflicting checkpoint acknowledgement")
        try:
            if type(doc["signature"]) is not str:
                raise ValueError("invalid signature field")
            signature = base64.b64decode(doc["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature size")
            independently_pinned_custodians[identity].verify(
                signature, serialize(payload))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise EvidenceRejected("custody signature invalid") from exc
        seen.add(identity)
    if len(seen) < THRESHOLD:
        raise EvidenceRejected("custody quorum missing")


def inspect_recovery(register, trusted_checkpoint_signer: Ed25519PublicKey,
                     pinned_genesis_digest: str, external_latest_digest: str,
                     receipts: list[bytes],
                     independently_pinned_custodians: dict[str, Ed25519PublicKey]) -> dict:
    """Return DENY-only status; never update either local or external state.

    External latest may equal local latest (already independently published),
    or EXACTLY the predecessor of the last signed event (one pending publish).
    Any deeper lag, fork, missing proof, or conflicting receipt is rejected.
    """
    check_hex(external_latest_digest)
    with closing(connect(register)) as con:
        con.execute("BEGIN")
        events = con.execute(
            "SELECT generation,raw FROM checkpoint_events ORDER BY generation").fetchall()
        if events:
            local_raw = events[-1][1]
        else:
            row = con.execute("SELECT raw FROM checkpoint_genesis WHERE id=1").fetchone()
            if row is None:
                raise EvidenceRejected("missing genesis")
            local_raw = row[0]
        if type(local_raw) is not bytes:
            raise EvidenceRejected("invalid local checkpoint bytes")
        local_digest = digest(local_raw)
        verified = replay(con, trusted_checkpoint_signer, pinned_genesis_digest,
                          local_digest)
        if external_latest_digest == local_digest:
            if receipts:
                raise EvidenceRejected("unexpected custody proof for anchored head")
            con.execute("COMMIT")
            return {"status": "ANCHORED", "generation": verified["generation"],
                    "latest_digest": local_digest, "decision": "HOLD",
                    "authorization": "DENY"}
        if not events:
            raise EvidenceRejected("external anchor and genesis differ")
        generation, last = events[-1]
        if generation != verified["generation"]:
            raise EvidenceRejected("noncontiguous latest generation")
        if len(events) == 1:
            previous = con.execute(
                "SELECT raw FROM checkpoint_genesis WHERE id=1").fetchone()[0]
        else:
            previous = events[-2][1]
        previous_digest = digest(previous)
        if external_latest_digest != previous_digest:
            raise EvidenceRejected("external anchor stale, forked or unrecognized")
        state = {k: verified[k] for k in ("sequence", "head", "root_id")}
        verify_receipts(generation, previous_digest, local_digest, state,
                        receipts, independently_pinned_custodians)
        con.execute("COMMIT")
        return {"status": "PENDING_EXTERNAL_PUBLICATION",
                "generation": generation, "previous_digest": previous_digest,
                "latest_digest": local_digest, "decision": "HOLD",
                "authorization": "DENY"}
