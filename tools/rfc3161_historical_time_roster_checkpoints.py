#!/usr/bin/env python3
"""PALACO v3.9: independent historical time-roster transition checkpoints.

Separately witnessed governance-approved v3.8 roster transition; exact
transition, signatures, historical publication, prior-checkpoint hash,
and independently pinned checkpoint digest. Competing valid successors
to the same historical predecessor are quarantined. No UTC or authority.
"""
import hashlib
import importlib.util
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_time_roster_v38",
    Path(__file__).with_name("rfc3161_time_witness_roster_continuity.py"))
roster = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(roster)
registry = roster.registry

DOMAIN = b"PALACO-HISTORICAL-TIME-ROSTER-CHECKPOINT-V3.9\x00"
MAX_WITNESSES = 16
ROSTER_KEYS = roster.ARG_KEYS
EVIDENCE_KEYS = frozenset({
    "roster_inputs", "previous_checkpoint_sha256",
    "expected_checkpoint_sha256", "checkpoint_signatures",
    "checkpoint_witness_keys", "checkpoint_witness_organizations",
    "revoked_checkpoint_witnesses"})


def _deny(reason, conflicting=False):
    return {"historical_time_roster_checkpoint_valid": False,
            "historical_roster_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _checkpoint_statement(inputs, verified, previous):
    governance_hash = hashlib.sha256(
        b"PALACO-TIME-ROSTER-GOVERNANCE-SET-V3.9\x00"
        + registry._canonical(inputs["governance_signatures"])).hexdigest()
    roster_binding_signatures_hash = hashlib.sha256(
        b"PALACO-TIME-ROSTER-BINDING-SET-V3.9\x00"
        + registry._canonical(inputs["roster_binding_signatures"])).hexdigest()
    return registry._canonical({
        "schema_version": "3.9.0",
        "previous_checkpoint_sha256": previous,
        "historical_roster_revision": verified["historical_roster_revision"],
        "successor_roster_revision": verified["successor_roster_revision"],
        "historical_roster_sha256": verified["historical_roster_sha256"],
        "successor_roster_sha256": verified["successor_roster_sha256"],
        "time_window_statement_sha256": verified["time_window_statement_sha256"],
        "time_anchor_sha256": verified["time_anchor_sha256"],
        "roster_binding_sha256": verified["roster_binding_sha256"],
        "governance_signatures_sha256": governance_hash,
        "roster_binding_signatures_sha256": roster_binding_signatures_hash,
    })


def verify_historical_time_roster_checkpoint(
        roster_inputs, previous_checkpoint_sha256, expected_checkpoint_sha256,
        checkpoint_signatures, checkpoint_witness_keys,
        checkpoint_witness_organizations, revoked_checkpoint_witnesses):
    """Independently witnessed, externally pinned hash of one valid transition."""
    if (type(roster_inputs) is not dict or set(roster_inputs) != ROSTER_KEYS
            or type(previous_checkpoint_sha256) is not str
            or not registry.HEX64.fullmatch(previous_checkpoint_sha256)
            or type(expected_checkpoint_sha256) is not str
            or not registry.HEX64.fullmatch(expected_checkpoint_sha256)
            or type(checkpoint_signatures) is not list
            or not 2 <= len(checkpoint_signatures) <= MAX_WITNESSES
            or type(checkpoint_witness_keys) is not dict
            or type(checkpoint_witness_organizations) is not dict
            or type(revoked_checkpoint_witnesses) not in (set, frozenset)):
        return _deny("invalid-historical-checkpoint-evidence-policy")
    upstream = roster.verify_time_witness_roster_continuity(**roster_inputs)
    if not upstream["time_witness_roster_valid"]:
        return _deny("historical-roster-" + upstream["reason"])
    raw = _checkpoint_statement(roster_inputs, upstream, previous_checkpoint_sha256)
    digest = hashlib.sha256(DOMAIN + raw).hexdigest()
    if digest != expected_checkpoint_sha256:
        return _deny("independent-time-roster-checkpoint-pin-mismatch")
    try:
        historic = registry._decode(roster_inputs["historical_registry_raw"])
    except ValueError as exc:
        return _deny("invalid-historical-roster-" + str(exc))
    # A checkpoint witness must be independent of BOTH the time witnesses
    # and governance signers in this strict evidence profile.
    prohibited_keys = {data["key_hex"] for data in historic["members"].values()}
    prohibited_keys.update(roster_inputs["governance_keys"].values())
    identities, keys, orgs = set(), set(), set()
    for entry in checkpoint_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("malformed-checkpoint-witness-entry")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)):
            return _deny("invalid-checkpoint-witness-signature-encoding")
        if wid in identities or wid in revoked_checkpoint_witnesses:
            return _deny("duplicate-or-revoked-checkpoint-witness")
        key = checkpoint_witness_keys.get(wid)
        org = checkpoint_witness_organizations.get(wid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-authenticated-checkpoint-witness")
        if key in keys or key in prohibited_keys:
            return _deny("reused-or-nonindependent-checkpoint-key")
        if org in roster_inputs["governance_organizations"].values():
            return _deny("checkpoint-witness-governance-organization-overlap")
        if org in {data["organization"] for data in historic["members"].values()}:
            return _deny("checkpoint-witness-time-organization-overlap")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + raw)
        except (ValueError, InvalidSignature):
            return _deny("invalid-historical-checkpoint-signature")
        identities.add(wid)
        keys.add(key)
        orgs.add(org)
    if len(orgs) < 2:
        return _deny("insufficient-independent-checkpoint-organizations")
    return {"historical_time_roster_checkpoint_valid": True,
            "historical_roster_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "independent-historical-roster-checkpoint-signed-no-complete-time-proof",
            "previous_checkpoint_sha256": previous_checkpoint_sha256,
            "checkpoint_sha256": digest,
            "historical_roster_revision": upstream["historical_roster_revision"],
            "successor_roster_revision": upstream["successor_roster_revision"],
            "historical_roster_sha256": upstream["historical_roster_sha256"],
            "successor_roster_sha256": upstream["successor_roster_sha256"],
            "time_window_statement_sha256": upstream["time_window_statement_sha256"],
            "checkpoint_witness_count": len(identities),
            "checkpoint_organization_count": len(orgs)}


def inspect_historical_time_roster_checkpoint_fork(left_inputs, right_inputs):
    """Only detect competing independently signed successors of ONE predecessor."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != EVIDENCE_KEYS or set(right_inputs) != EVIDENCE_KEYS):
        return _deny("invalid-competing-historical-checkpoints")
    try:
        left = verify_historical_time_roster_checkpoint(**left_inputs)
        right = verify_historical_time_roster_checkpoint(**right_inputs)
    except (TypeError, KeyError, ValueError):
        return _deny("invalid-competing-historical-checkpoints")
    if not (left["historical_time_roster_checkpoint_valid"]
            and right["historical_time_roster_checkpoint_valid"]):
        return _deny("unverified-competing-historical-checkpoints")
    if (left["previous_checkpoint_sha256"] != right["previous_checkpoint_sha256"]
            or left["historical_roster_sha256"] != right["historical_roster_sha256"]
            or left["historical_roster_revision"] != right["historical_roster_revision"]
            or left["successor_roster_revision"] != right["successor_roster_revision"]):
        return _deny("different-historical-checkpoint-predecessors")
    if left["successor_roster_sha256"] == right["successor_roster_sha256"]:
        return _deny("same-successor-register-no-roster-fork")
    return _deny("independently-witnessed-conflicting-roster-successors", conflicting=True)
