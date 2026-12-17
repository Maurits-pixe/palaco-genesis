#!/usr/bin/env python3
"""PALACO INDUSTRIE v2.0: independent Ed25519 witnesses for conflicting forks.

All outputs remain review-only. Trusted keys, their organizations, revocations,
and ledger pins must be independently authenticated by the caller.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_review_session_fork_v19",
    Path(__file__).with_name("review_session_fork_inspection.py"))
fork = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fork)

DOMAIN = b"PALACO-SESSION-FORK-WITNESS-V2\x00"
FIELDS = frozenset({
    "schema_version", "predecessor_head", "predecessor_count",
    "candidate_a_head", "candidate_a_count", "candidate_a_evidence_sha256",
    "candidate_b_head", "candidate_b_count", "candidate_b_evidence_sha256",
    "finding",
})
SIGNATURE_FIELDS = frozenset({"witness_id", "signature_hex"})
MAX_WITNESSES = 16
MAX_WITNESS_ID = 128
MIN_ORGANIZATIONS = 2


def _deny(reason):
    return fork.evidence.succession.ledger._out(
        fork_witness_valid=False, reason=reason)


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _payload(predecessor_head, predecessor_count,
             a_head, a_count, a_evidence_pin,
             b_head, b_count, b_evidence_pin):
    return {
        "schema_version": "2.0.0",
        "predecessor_head": predecessor_head,
        "predecessor_count": predecessor_count,
        "candidate_a_head": a_head,
        "candidate_a_count": a_count,
        "candidate_a_evidence_sha256": a_evidence_pin,
        "candidate_b_head": b_head,
        "candidate_b_count": b_count,
        "candidate_b_evidence_sha256": b_evidence_pin,
        "finding": "conflicting-valid-successors-quarantined",
    }


def verify_independent_fork_witnesses(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin,
        witness_signatures, trusted_witness_keys, witness_organizations,
        revoked_witness_ids):
    """Verify signed evidence of an already checked fork, NEVER approve it.

    trusted_witness_keys maps witness IDs to independently pinned raw
    Ed25519 public keys as lowercase hex. witness_organizations maps
    those IDs to independently authenticated organizational identifiers.
    """
    hex64 = fork.evidence.succession.ledger.handoff.HEX
    pins = (predecessor_head, candidate_a_head, candidate_b_head,
            candidate_a_evidence_pin, candidate_b_evidence_pin)
    counts = (predecessor_count, candidate_a_count, candidate_b_count)
    if (any(type(x) is not str or not hex64.fullmatch(x) for x in pins)
            or any(type(x) is not int or not 0 <= x <= 10000 for x in counts)):
        return _deny("invalid-independent-fork-checkpoint-pins")
    if (type(witness_signatures) is not list
            or not 2 <= len(witness_signatures) <= MAX_WITNESSES
            or type(trusted_witness_keys) is not dict
            or type(witness_organizations) is not dict
            or type(revoked_witness_ids) not in (set, frozenset)):
        return _deny("invalid-independent-fork-witness-policy")
    if any(type(x) is not str for x in revoked_witness_ids):
        return _deny("invalid-independent-fork-witness-policy")

    # Verify both complete SQLite histories and both independently pinned
    # transition evidence records before even considering witness signatures.
    inspected = fork.inspect_competing_review_session_successors(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin)
    if not inspected["fork_review_valid"] or not inspected["conflicting_successors"]:
        return _deny("unverified-or-nonconflicting-fork-" + inspected["reason"])

    payload = _payload(predecessor_head, predecessor_count,
                       candidate_a_head, candidate_a_count, candidate_a_evidence_pin,
                       candidate_b_head, candidate_b_count, candidate_b_evidence_pin)
    signed_message = DOMAIN + _canonical(payload)
    witnessed = set()
    organizations = set()
    signing_keys = set()
    for entry in witness_signatures:
        if type(entry) is not dict or set(entry) != SIGNATURE_FIELDS:
            return _deny("invalid-fork-witness-entry")
        witness_id, signature = entry["witness_id"], entry["signature_hex"]
        if (type(witness_id) is not str or not 1 <= len(witness_id) <= MAX_WITNESS_ID
                or type(signature) is not str or len(signature) != 128):
            return _deny("invalid-fork-witness-entry")
        try:
            raw_sig = bytes.fromhex(signature)
        except ValueError:
            return _deny("invalid-fork-witness-signature-encoding")
        if signature != raw_sig.hex():
            return _deny("noncanonical-fork-witness-signature")
        if witness_id in witnessed or witness_id in revoked_witness_ids:
            return _deny("replayed-or-revoked-fork-witness")
        key_hex = trusted_witness_keys.get(witness_id)
        organization = witness_organizations.get(witness_id)
        if (type(key_hex) is not str or not hex64.fullmatch(key_hex)
                or type(organization) is not str
                or not 1 <= len(organization) <= MAX_WITNESS_ID):
            return _deny("missing-authenticated-fork-witness-trust")
        if key_hex in signing_keys:
            return _deny("duplicate-fork-witness-public-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
                raw_sig, signed_message)
        except (ValueError, InvalidSignature):
            return _deny("invalid-fork-witness-signature")
        witnessed.add(witness_id)
        signing_keys.add(key_hex)
        organizations.add(organization)
    if len(organizations) < MIN_ORGANIZATIONS:
        return _deny("insufficient-independent-fork-witness-organizations")
    return fork.evidence.succession.ledger._out(
        fork_witness_valid=True, state="pending-review",
        reason="independent-fork-witnesses-verified-quarantine-maintained",
        witness_count=len(witnessed), witness_organization_count=len(organizations),
        fork_evidence_sha256=hashlib.sha256(signed_message).hexdigest(),
        conflicting_successors=True)
