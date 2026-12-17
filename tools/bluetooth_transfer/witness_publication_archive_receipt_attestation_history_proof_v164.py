"""PALACO Bluetooth v16.4 — dual-auditor attestation-register comparison proof.

Replays both independently pinned v16.2 archives through v16.3 before
signing or verification. Binds ordered sources, counts, heads, common
prefix and classification. Two auditor keys must be distinct from the
top-level archive recipients and archivists. Not physical custody,
global consensus or permission to advance trust. GO-13 HOLD/DENY.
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
from witness_publication_archive_receipt_attestation_history_compare_v163 import (
    SIDE_FIELDS, compare_received_histories,
)

VERSION = "PALACO-BT-CI-DUAL-WITNESS-ATTESTATION-REGISTER-COMPARE-V1"
FIELDS = {"version", "nonce", "first_bundle_digest", "second_bundle_digest",
          "first_database_digest", "second_database_digest",
          "first_head", "second_head", "first_count", "second_count",
          "shared_head", "shared_events", "classification",
          "auditor_ids", "decision", "authorization", "signatures"}
MAX_PROOF = 8192
CLASSIFICATIONS = {"MATCHING_VERIFIED_ATTESTATION_REGISTERS",
                   "VERIFIED_ATTESTATION_REGISTER_PREFIX_EXTENSION",
                   "CONFLICTING_VERIFIED_ATTESTATION_REGISTER_SUCCESSORS"}


def _auditors(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two separately trusted comparison-history auditors required")
    return roster


def _body(first: dict, second: dict, nonce: str,
          auditors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    _auditors(auditors)
    if (type(first) is not dict or set(first) != SIDE_FIELDS
            or type(second) is not dict or set(second) != SIDE_FIELDS):
        raise EvidenceRejected("complete original independently pinned v16.2 archives required")
    result = compare_received_histories(first, second)
    if (result["status"] != "INDEPENDENTLY_REPLAYED_RECEIVED_ATTESTATION_REGISTERS"
            or result["classification"] not in CLASSIFICATIONS
            or result["decision"] != "HOLD"
            or result["authorization"] != "DENY"
            or result["first_bundle_digest"] != first["independent_bundle_digest"]
            or result["second_bundle_digest"] != second["independent_bundle_digest"]):
        raise EvidenceRejected("source comparison history not independently replayed")
    source_roles = set(first["trusted_archivists"]) | set(first["trusted_recipients"])
    source_roles |= set(second["trusted_archivists"]) | set(second["trusted_recipients"])
    if source_roles.intersection(auditors):
        raise EvidenceRejected("comparison auditors must be separate from source roles")
    return {
        "version": VERSION, "nonce": nonce,
        "first_bundle_digest": result["first_bundle_digest"],
        "second_bundle_digest": result["second_bundle_digest"],
        "first_database_digest": result["first_database_digest"],
        "second_database_digest": result["second_database_digest"],
        "first_head": result["first_head"], "second_head": result["second_head"],
        "first_count": result["first_count"], "second_count": result["second_count"],
        "shared_head": result["shared_head"], "shared_events": result["shared_events"],
        "classification": result["classification"],
        "auditor_ids": sorted(auditors),
        "decision": "HOLD", "authorization": "DENY",
    }


def create_proof(first: dict, second: dict, nonce: str,
                 auditors: tuple[Ed25519PrivateKey, Ed25519PrivateKey]) -> bytes:
    if (type(auditors) is not tuple or len(auditors) != 2
            or any(not isinstance(k, Ed25519PrivateKey) for k in auditors)):
        raise EvidenceRejected("two independent signed comparison-history auditors required")
    roster = {public_id(k.public_key()): k.public_key() for k in auditors}
    body = _body(first, second, nonce, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in auditors}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_PROOF:
        raise EvidenceRejected("signed comparison-history proof oversized")
    return raw


def verify_proof(raw: bytes, independent_proof_digest: str,
                 first: dict, second: dict, nonce: str,
                 trusted_auditors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_proof_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_PROOF
            or digest(raw) != independent_proof_digest):
        raise EvidenceRejected("comparison-history proof not independently SHA-256 pinned")
    document = strictly_parse(raw, FIELDS)
    if serialize(document) != raw:
        raise EvidenceRejected("noncanonical signed comparison-history proof")
    body = _body(first, second, nonce, trusted_auditors)
    if serialize({key: value for key, value in document.items()
                  if key != "signatures"}) != serialize(body):
        raise EvidenceRejected("comparison proof binds another source history or classification")
    signatures = document["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_auditors):
        raise EvidenceRejected("comparison history independent witness quorum incomplete")
    for identity, key in trusted_auditors.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature encoding")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 signature")
            key.verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("forged independent comparison-history witness signature") from exc
    return {
        "status": "VERIFIED_PINNED_DUAL_WITNESS_ATTESTATION_REGISTER_ATTESTATION",
        "proof_digest": independent_proof_digest,
        "classification": body["classification"],
        "shared_events": body["shared_events"], "shared_head": body["shared_head"],
        "first_head": body["first_head"], "second_head": body["second_head"],
        "first_bundle_digest": body["first_bundle_digest"],
        "second_bundle_digest": body["second_bundle_digest"],
        "decision": "HOLD", "authorization": "DENY",
    }
