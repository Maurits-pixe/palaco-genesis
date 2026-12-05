"""PALACO Bluetooth v15.2 — signed independent incident register comparison.

Two complete v15.0 portable incident registers, their original SHA-256
high-water and database pins, Ed25519 recipients and all nested signed fork
histories are independently replayed by v15.1 before any attestation.
Two independent comparison auditors sign a canonical record binding both
original received archive digests, exact terminal heads/counts, shared prefix,
classification and independently provided nonces. Verification repeats the
full source replay and verifies each signature, using an externally retained
SHA-256 of the resulting attestation.

These cryptographic signatures cannot prove remote delivery, global
publication or authorization. GO-13 DRAFT/HOLD/DENY. No merge/deployment.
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
from witness_publication_archive_receipt_checkpoint_fork_handoff_compare_v151 import (
    SIDE_FIELDS, compare_received_histories,
)

VERSION = "PALACO-BT-CI-DUAL-WITNESS-RECEIVED-INCIDENT-COMPARISON-V1"
FIELDS = {"version", "nonce", "first_bundle_digest", "second_bundle_digest",
          "first_database_digest", "second_database_digest",
          "first_head", "second_head", "first_count", "second_count",
          "shared_head", "shared_events", "classification",
          "auditor_ids", "decision", "authorization", "signatures"}
MAX_PROOF_BYTES = 8192
CLASSIFICATIONS = {
    "MATCHING_VERIFIED_INCIDENT_REGISTERS",
    "VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION",
    "CONFLICTING_VERIFIED_INCIDENT_REGISTER_SUCCESSORS",
}


def _auditors(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted comparison auditors required")
    return roster


def _body(first: dict, second: dict, nonce: str,
          auditors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    _auditors(auditors)
    if (type(first) is not dict or type(second) is not dict
            or set(first) != SIDE_FIELDS or set(second) != SIDE_FIELDS):
        raise EvidenceRejected("complete original independently pinned received archives required")
    # Full dual-archive replay, including original SQLite source events and all
    # originally trusted signatures, MUST precede attestation or acceptance.
    compared = compare_received_histories(first, second)
    if (compared["status"] != "INDEPENDENTLY_REPLAYED_RECEIVED_INCIDENT_REGISTERS"
            or compared["classification"] not in CLASSIFICATIONS
            or compared["authorization"] != "DENY"
            or compared["decision"] != "HOLD"
            or compared["first_bundle_digest"] != first["independently_pinned_bundle_digest"]
            or compared["second_bundle_digest"] != second["independently_pinned_bundle_digest"]):
        raise EvidenceRejected("recovery incident register comparison not independently verified")
    return {
        "version": VERSION, "nonce": nonce,
        "first_bundle_digest": compared["first_bundle_digest"],
        "second_bundle_digest": compared["second_bundle_digest"],
        "first_database_digest": first["independently_pinned_database_digest"],
        "second_database_digest": second["independently_pinned_database_digest"],
        "first_head": compared["first_head"],
        "second_head": compared["second_head"],
        "first_count": compared["first_count"],
        "second_count": compared["second_count"],
        "shared_head": compared["shared_head"],
        "shared_events": compared["shared_events"],
        "classification": compared["classification"],
        "auditor_ids": sorted(auditors),
        "decision": "HOLD", "authorization": "DENY",
    }


def create_comparison(first: dict, second: dict, nonce: str,
                      auditors: tuple[Ed25519PrivateKey, Ed25519PrivateKey]) -> bytes:
    if type(auditors) is not tuple or len(auditors) != 2:
        raise EvidenceRejected("two independent signed comparison attestations required")
    roster = {public_id(k.public_key()): k.public_key() for k in auditors}
    body = _body(first, second, nonce, roster)
    signatures = {
        public_id(key.public_key()): base64.b64encode(
            key.sign(serialize(body))).decode("ascii") for key in auditors
    }
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_PROOF_BYTES:
        raise EvidenceRejected("signed incident comparison oversized")
    return raw


def verify_comparison(raw: bytes, independent_proof_digest: str,
                      first: dict, second: dict, nonce: str,
                      trusted_auditors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_proof_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_PROOF_BYTES
            or digest(raw) != independent_proof_digest):
        raise EvidenceRejected("comparison attestation lacks independent SHA-256 pin")
    document = strictly_parse(raw, FIELDS)
    if serialize(document) != raw:
        raise EvidenceRejected("noncanonical comparison attestation")
    body = _body(first, second, nonce, trusted_auditors)
    if {key: value for key, value in document.items() if key != "signatures"} != body:
        raise EvidenceRejected("comparison statement differs from original verified histories")
    signatures = document["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_auditors):
        raise EvidenceRejected("two original signed comparison witnesses mandatory")
    for identity, key in trusted_auditors.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text Ed25519 signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged independent incident comparison auditor") from exc
    return {
        "status": "VERIFIED_PINNED_DUAL_WITNESS_INCIDENT_REGISTER_COMPARISON",
        "proof_digest": independent_proof_digest,
        "classification": body["classification"],
        "shared_events": body["shared_events"],
        "shared_head": body["shared_head"],
        "first_head": body["first_head"],
        "second_head": body["second_head"],
        "first_bundle_digest": body["first_bundle_digest"],
        "second_bundle_digest": body["second_bundle_digest"],
        "decision": "HOLD", "authorization": "DENY",
    }
