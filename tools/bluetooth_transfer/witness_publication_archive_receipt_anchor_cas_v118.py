"""PALACO Bluetooth v11.8: dual-approved, readback-bound anchor recovery proof.

OFFLINE, deny-only reference: never writes or advances an external anchor.
Two independently pinned reviewers approve a specific one-event v11.7
candidate. An independent anchor-store observer signs the exact compare-and-
swap (CAS) old/new tuple, attempt nonce and post-write readback. Verification
also requires an independently obtained actual readback and externally pinned
proof digest. A signed readback is testimony, not physical durability.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_anchor_review_v117 import (
    PENDING, FIELDS as REVIEW_FIELDS,
)

VERSION = "PALACO-BT-CI-EXTERNAL-ANCHOR-CAS-PROOF-V1"
INTENT_VERSION = "PALACO-BT-CI-EXTERNAL-ANCHOR-CAS-INTENT-V1"
INTENT_FIELDS = {"version", "nonce", "review_digest", "prior_cycles", "prior_head",
                 "prior_registry", "next_cycles", "candidate_head", "next_registry",
                 "reviewer_ids", "decision", "authorization", "signatures"}
OBS_FIELDS = {"version", "intent_digest", "nonce", "old_head", "old_registry",
              "new_head", "new_registry", "old_cycles", "new_cycles",
              "readback_head", "readback_registry", "readback_cycles",
              "observer_id", "decision", "authorization", "signature"}
MAX_BYTES = 8192


def _parse(raw: bytes, fields: set[str]) -> dict:
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise EvidenceRejected("invalid recovery evidence bytes")
    doc = strictly_parse(raw, fields)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical recovery evidence")
    return doc


def _verify(key: Ed25519PublicKey, encoded: object, data: bytes) -> None:
    try:
        if type(encoded) is not str:
            raise ValueError("signature must be text")
        signature = base64.b64decode(encoded, validate=True)
        if len(signature) != 64:
            raise ValueError("wrong signature size")
        key.verify(signature, data)
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid independent recovery signature") from exc


def _candidate(review: bytes, independently_pinned_review_digest: str) -> dict:
    check_hex(independently_pinned_review_digest)
    if digest(review) != independently_pinned_review_digest:
        raise EvidenceRejected("untrusted review digest")
    source = _parse(review, REVIEW_FIELDS)
    if (source["classification"] != PENDING
            or source["decision"] != "HOLD"
            or source["authorization"] != "DENY"
            or type(source["prior_cycles"]) is not int
            or type(source["next_cycles"]) is not int
            or source["next_cycles"] != source["prior_cycles"] + 1):
        raise EvidenceRejected("only exactly one pending locally committed cycle can be reviewed")
    for field in ("prior_head", "prior_registry", "candidate_head", "next_registry"):
        check_hex(source[field])
    return source


def _intent_body(review: bytes, review_digest: str, nonce: str,
                 reviewer_ids: list[str]) -> dict:
    check_hex(nonce)
    if type(reviewer_ids) is not list or len(reviewer_ids) != 2 or len(set(reviewer_ids)) != 2:
        raise EvidenceRejected("two distinct independent reviewers required")
    if any(type(x) is not str for x in reviewer_ids):
        raise EvidenceRejected("invalid reviewer identity")
    source = _candidate(review, review_digest)
    return {"version": INTENT_VERSION, "nonce": nonce,
            "review_digest": review_digest, "prior_cycles": source["prior_cycles"],
            "prior_head": source["prior_head"], "prior_registry": source["prior_registry"],
            "next_cycles": source["next_cycles"],
            "candidate_head": source["candidate_head"],
            "next_registry": source["next_registry"],
            "reviewer_ids": sorted(reviewer_ids), "decision": "HOLD",
            "authorization": "DENY"}


def create_intent(review: bytes, independently_pinned_review_digest: str,
                  nonce: str, first: Ed25519PrivateKey,
                  second: Ed25519PrivateKey) -> bytes:
    signers = [(public_id(k.public_key()), k) for k in (first, second)]
    body = _intent_body(review, independently_pinned_review_digest, nonce,
                        [identity for identity, _ in signers])
    signatures = {identity: base64.b64encode(k.sign(serialize(body))).decode("ascii")
                  for identity, k in signers}
    result = serialize({**body, "signatures": signatures})
    if len(result) > MAX_BYTES:
        raise EvidenceRejected("oversized signed intent")
    return result


def verify_intent(raw: bytes, review: bytes, independently_pinned_review_digest: str,
                  independent_reviewer_keys: dict[str, Ed25519PublicKey],
                  independently_pinned_intent_digest: str,
                  expected_nonce: str) -> dict:
    check_hex(independently_pinned_intent_digest)
    if digest(raw) != independently_pinned_intent_digest:
        raise EvidenceRejected("replayed or substituted recovery intent")
    document = _parse(raw, INTENT_FIELDS)
    if (type(independent_reviewer_keys) is not dict
            or len(independent_reviewer_keys) != 2
            or any(public_id(k) != identity
                   for identity, k in independent_reviewer_keys.items())):
        raise EvidenceRejected("invalid independent reviewer roster")
    body = _intent_body(review, independently_pinned_review_digest,
                        expected_nonce, list(independent_reviewer_keys))
    if {k: v for k, v in document.items() if k != "signatures"} != body:
        raise EvidenceRejected("recovery intent changed or wrong nonce")
    signatures = document["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independent_reviewer_keys):
        raise EvidenceRejected("missing or duplicate recovery authorization")
    for identity, key in independent_reviewer_keys.items():
        _verify(key, signatures[identity], serialize(body))
    return body


def _observation_body(intent: dict, intent_digest: str, observer: Ed25519PublicKey,
                      readback_head: str, readback_registry: str,
                      readback_cycles: int) -> dict:
    for value in (intent_digest, readback_head, readback_registry):
        check_hex(value)
    if type(readback_cycles) is not int:
        raise EvidenceRejected("readback cycle type invalid")
    return {"version": VERSION, "intent_digest": intent_digest,
            "nonce": intent["nonce"], "old_head": intent["prior_head"],
            "old_registry": intent["prior_registry"],
            "new_head": intent["candidate_head"],
            "new_registry": intent["next_registry"],
            "old_cycles": intent["prior_cycles"], "new_cycles": intent["next_cycles"],
            "readback_head": readback_head,
            "readback_registry": readback_registry,
            "readback_cycles": readback_cycles, "observer_id": public_id(observer),
            "decision": "HOLD", "authorization": "DENY"}


def create_observation(intent: bytes, review: bytes, review_digest: str,
                       reviewer_keys: dict[str, Ed25519PublicKey],
                       intent_digest: str, expected_nonce: str,
                       readback_head: str, readback_registry: str,
                       readback_cycles: int,
                       observer: Ed25519PrivateKey) -> bytes:
    approved = verify_intent(intent, review, review_digest, reviewer_keys,
                             intent_digest, expected_nonce)
    body = _observation_body(approved, intent_digest, observer.public_key(),
                             readback_head, readback_registry, readback_cycles)
    result = serialize({**body, "signature": base64.b64encode(
        observer.sign(serialize(body))).decode("ascii")})
    if len(result) > MAX_BYTES:
        raise EvidenceRejected("oversized signed readback evidence")
    return result


def verify_observation(raw: bytes, intent: bytes, review: bytes,
                       independently_pinned_review_digest: str,
                       reviewers: dict[str, Ed25519PublicKey],
                       independently_pinned_intent_digest: str,
                       independently_pinned_observation_digest: str,
                       nonce: str, independently_trusted_observer: Ed25519PublicKey,
                       independently_read_head: str,
                       independently_read_registry: str,
                       independently_read_cycles: int) -> dict:
    check_hex(independently_pinned_observation_digest)
    if digest(raw) != independently_pinned_observation_digest:
        raise EvidenceRejected("external observation rollback or substitution")
    approved = verify_intent(intent, review, independently_pinned_review_digest,
                             reviewers, independently_pinned_intent_digest, nonce)
    doc = _parse(raw, OBS_FIELDS)
    expected = _observation_body(approved, independently_pinned_intent_digest,
                                 independently_trusted_observer,
                                 independently_read_head, independently_read_registry,
                                 independently_read_cycles)
    body = {k: v for k, v in doc.items() if k != "signature"}
    if body != expected:
        raise EvidenceRejected("readback or observer binding mismatch")
    _verify(independently_trusted_observer, doc["signature"], serialize(body))
    if (independently_read_head != approved["candidate_head"]
            or independently_read_registry != approved["next_registry"]
            or independently_read_cycles != approved["next_cycles"]):
        raise EvidenceRejected("external anchor not observed at proposed new version")
    return {"status": "VERIFIED_SIGNED_READBACK_CLAIM_ONLY",
            "cycles": approved["next_cycles"],
            "candidate_head": approved["candidate_head"],
            "decision": "HOLD", "authorization": "DENY"}
