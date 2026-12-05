"""PALACO Bluetooth v13.9 — witnessed, replayable historical comparison receipts.

Two distinct independently trusted archive custodians sign one canonical
comparison of TWO independently replayed v13.7 signer reports. An anchored
hash-chain over signed receipts detects stale replay, missing history,
duplicate ordered report pairs, rollback and differing receipt histories.
Each receipt is tied to a strict predecessor and sequence, a fresh externally
supplied nonce and the exact v13.8 classification. All source evidence must
be independently supplied and verified *again* during receipt inspection.

No remote CAS, physical custody, automatic authorization, or deployment.
GO-13 HOLD/DENY. Draft only.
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
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_signer_compare_v138 import (
    compare_independently_verified_reports,
)

VERSION = "PALACO-BT-CI-WITNESSED-HISTORIC-SIGNER-COMPARISON-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce",
          "first_report", "second_report", "first_source_index",
          "second_source_index", "classification", "comparison_digest",
          "custodian_ids", "decision", "authorization", "signatures"}
MAX_RECEIPT_BYTES = 8192
MAX_HISTORY = 10000


def _roster(custodians: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(custodians) is not dict or len(custodians) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or public_id(key) != identity
                   for identity, key in custodians.items())):
        raise EvidenceRejected("exactly two independent archive custodians required")
    return custodians


def _body(first: dict, second: dict, comparison: dict, sequence: int,
          previous_digest: str, nonce: str,
          custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(previous_digest)
    check_hex(nonce)
    _roster(custodians)
    if type(sequence) is not int or not 1 <= sequence <= MAX_HISTORY:
        raise EvidenceRejected("invalid witnessed comparison sequence")
    if (type(comparison) is not dict
            or comparison.get("status") != "INDEPENDENTLY_REPLAYED_HISTORICAL_SIGNER_COMPARISON"
            or comparison.get("decision") != "HOLD"
            or comparison.get("authorization") != "DENY"
            or comparison.get("first_digest") != first["independently_pinned_report_digest"]
            or comparison.get("second_digest") != second["independently_pinned_report_digest"]):
        raise EvidenceRejected("signed comparison is not bound to independently replayed evidence")
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous_digest, "nonce": nonce,
            "first_report": comparison["first_digest"],
            "second_report": comparison["second_digest"],
            "first_source_index": comparison["first_source_index"],
            "second_source_index": comparison["second_source_index"],
            "classification": comparison["classification"],
            "comparison_digest": digest(serialize(comparison)),
            "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def create_receipt(first: dict, second: dict, sequence: int,
                   previous_digest: str, nonce: str,
                   custodians: tuple[Ed25519PrivateKey, Ed25519PrivateKey]) -> bytes:
    if type(custodians) is not tuple or len(custodians) != 2:
        raise EvidenceRejected("two independent comparison signers required")
    roster = {public_id(k.public_key()): k.public_key() for k in custodians}
    comparison = compare_independently_verified_reports(first, second)
    body = _body(first, second, comparison, sequence, previous_digest, nonce, roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in custodians}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_RECEIPT_BYTES:
        raise EvidenceRejected("signed comparison receipt oversized")
    return raw


def verify_receipt(raw: bytes, independent_receipt_digest: str,
                   first: dict, second: dict, sequence: int,
                   previous_digest: str, nonce: str,
                   independently_trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_receipt_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_RECEIPT_BYTES
            or digest(raw) != independent_receipt_digest):
        raise EvidenceRejected("comparison receipt not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical comparison receipt")
    comparison = compare_independently_verified_reports(first, second)
    body = _body(first, second, comparison, sequence,
                 previous_digest, nonce, independently_trusted_custodians)
    if {name: value for name, value in doc.items() if name != "signatures"} != body:
        raise EvidenceRejected("receipt signs different source history, nonce or predecessor")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independently_trusted_custodians):
        raise EvidenceRejected("one or both independently trusted receipt signatures missing")
    for identity, key in independently_trusted_custodians.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature encoding")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged or invalid comparison custodian signature") from exc
    return {"status": "VERIFIED_PINNED_DUAL_WITNESSED_HISTORICAL_COMPARISON",
            "receipt_digest": independent_receipt_digest,
            "first_report": comparison["first_digest"],
            "second_report": comparison["second_digest"],
            "classification": comparison["classification"],
            "sequence": sequence, "previous_digest": previous_digest,
            "nonce": nonce, "decision": "HOLD", "authorization": "DENY"}


def replay_receipts(receipts: list[bytes], sources: list[dict],
                    independent_history_head: str, independent_history_count: int,
                    independently_trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    """Reverify every source, every signature, and every prior receipt.

    sources[i] has exact keys {first, second, nonce}; distinct nonces required.
    The independent history head/count must have been anchored OUTSIDE the
    receipt stream. Locally calculated heads are not independent trust.
    """
    check_hex(independent_history_head)
    _roster(independently_trusted_custodians)
    if (type(receipts) is not list or type(sources) is not list
            or type(independent_history_count) is not int
            or not 0 <= independent_history_count <= MAX_HISTORY
            or len(receipts) != independent_history_count
            or len(sources) != independent_history_count):
        raise EvidenceRejected("historical comparison high-water count differs")
    previous = ZERO
    seen_pairs = set()
    seen_nonces = set()
    for i, (raw, evidence) in enumerate(zip(receipts, sources), 1):
        if type(evidence) is not dict or set(evidence) != {"first", "second", "nonce"}:
            raise EvidenceRejected("incomplete independent historic comparison evidence")
        if evidence["nonce"] in seen_nonces:
            raise EvidenceRejected("replayed comparison nonce in historical register")
        seen_nonces.add(evidence["nonce"])
        verified = verify_receipt(
            raw, digest(raw), evidence["first"], evidence["second"], i,
            previous, evidence["nonce"], independently_trusted_custodians)
        pair = (verified["first_report"], verified["second_report"])
        if pair in seen_pairs:
            raise EvidenceRejected("historical duplicate ordered comparison pair")
        seen_pairs.add(pair)
        previous = verified["receipt_digest"]
    if previous != independent_history_head:
        raise EvidenceRejected("historical comparison receipt rollback or split view")
    return {"status": "VERIFIED_PINNED_WITNESSED_COMPARISON_HISTORY",
            "entries": independent_history_count,
            "latest_digest": previous,
            "decision": "HOLD", "authorization": "DENY"}
