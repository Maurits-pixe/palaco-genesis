#!/usr/bin/env python3
"""PALACO v3.8 — historical time-witness roster continuity and fork review.

Reuses governance-signed v2.1 trust registry succession and verifies that
v3.7 time-window witnesses belonged to the exact historical roster.
Witnesses additionally sign a domain-separated roster/window binding.
Read-only evidence: not trusted UTC, signature creation time or release.
"""
import hashlib
import importlib.util
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_time_window_v37",
    Path(__file__).with_name("rfc3161_independent_time_window_witnesses.py"))
window = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(window)
registry = window.registry
DOMAIN = b"PALACO-TIME-WITNESS-ROSTER-BINDING-V3.8\x00"
WINDOW_KEYS = frozenset({
    "policy_inputs", "raw_window_statement", "expected_statement_sha256",
    "witness_signatures", "trusted_witness_keys", "witness_organizations",
    "revoked_witnesses"})
ARG_KEYS = frozenset({
    "window_inputs", "historical_registry_raw", "successor_registry_raw",
    "expected_historical_registry_sha256", "expected_successor_registry_sha256",
    "governance_signatures", "governance_keys", "governance_organizations",
    "revoked_governors", "roster_binding_signatures",
    "expected_roster_binding_sha256"})


def _deny(reason, conflicting=False):
    return {"time_witness_roster_valid": False, "time_anchor_roster_conflict": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _binding(statement_sha256, roster_sha256, revision):
    return registry._canonical({
        "schema_version": "3.8.0",
        "time_window_statement_sha256": statement_sha256,
        "historical_roster_sha256": roster_sha256,
        "historical_roster_revision": revision})


def verify_time_witness_roster_continuity(
        window_inputs, historical_registry_raw, successor_registry_raw,
        expected_historical_registry_sha256, expected_successor_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors, roster_binding_signatures,
        expected_roster_binding_sha256):
    """Check policy-governed historic witness roster for the exact v3.7 head."""
    if (type(window_inputs) is not dict or set(window_inputs) != WINDOW_KEYS
            or type(expected_roster_binding_sha256) is not str
            or not registry.HEX64.fullmatch(expected_roster_binding_sha256)
            or type(roster_binding_signatures) is not list
            or not 2 <= len(roster_binding_signatures) <= 16):
        return _deny("invalid-historical-time-roster-policy")
    try:
        historic = registry._decode(historical_registry_raw)
        successor = registry._decode(successor_registry_raw)
    except ValueError as exc:
        return _deny("invalid-time-witness-roster-" + str(exc))
    transition = registry.verify_witness_trust_registry_transition(
        historical_registry_raw, successor_registry_raw,
        expected_historical_registry_sha256, expected_successor_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors)
    if not transition["registry_transition_valid"]:
        return _deny("time-witness-governance-" + transition["reason"])
    historic_keys = {wid: data["key_hex"] for wid, data in historic["members"].items()}
    historic_orgs = {wid: data["organization"] for wid, data in historic["members"].items()}
    if (window_inputs["trusted_witness_keys"] != historic_keys
            or window_inputs["witness_organizations"] != historic_orgs
            or window_inputs["revoked_witnesses"] != set(historic["revoked_ids"])):
        return _deny("historical-time-witness-roster-substitution")
    verified = window.verify_independent_time_window_witness_quorum(**window_inputs)
    if not verified["independent_time_witness_quorum_valid"]:
        return _deny("time-window-" + verified["reason"])
    binding = _binding(verified["statement_sha256"],
                       expected_historical_registry_sha256, historic["revision"])
    digest = hashlib.sha256(DOMAIN + binding).hexdigest()
    if digest != expected_roster_binding_sha256:
        return _deny("independent-time-roster-binding-pin-mismatch")
    authorized = {item["witness_id"] for item in window_inputs["witness_signatures"]}
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in roster_binding_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("invalid-time-roster-binding-entry")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str or not registry.HEX128.fullmatch(signature)
                or wid not in authorized):
            return _deny("unbound-time-roster-witness")
        if wid in seen_ids or wid in historic["revoked_ids"]:
            return _deny("duplicate-or-historically-revoked-time-witness")
        key = historic_keys.get(wid)
        org = historic_orgs.get(wid)
        if key is None or org is None:
            return _deny("untrusted-time-roster-binding-witness")
        if key in seen_keys:
            return _deny("duplicate-time-roster-binding-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + binding)
        except (ValueError, InvalidSignature):
            return _deny("invalid-time-roster-binding-signature")
        seen_ids.add(wid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-time-roster-organizations")
    return {"time_witness_roster_valid": True, "time_anchor_roster_conflict": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "governed-historical-roster-and-time-window-signatures-verified",
            "historical_roster_revision": historic["revision"],
            "successor_roster_revision": successor["revision"],
            "historical_roster_sha256": expected_historical_registry_sha256,
            "successor_roster_sha256": expected_successor_registry_sha256,
            "roster_binding_sha256": digest,
            "time_window_statement_sha256": verified["statement_sha256"],
            "time_anchor_sha256": verified["time_anchor_sha256"],
            "tsa_certificate_sha256": verified["tsa_certificate_sha256"],
            "tsa_policy_oid": verified["tsa_policy_oid"],
            "witness_signature_set_sha256": verified["witness_signature_set_sha256"],
            "binding_witness_count": len(seen_ids),
            "binding_organization_count": len(seen_orgs)}


def inspect_historical_time_roster_equivocation(left_inputs, right_inputs):
    """Quarantine competing signed time windows for the SAME historical roster.

    Different historical roster revisions must not be conflated. Distinct
    time windows are potential publication conflicts, not clock fraud.
    """
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARG_KEYS or set(right_inputs) != ARG_KEYS):
        return _deny("invalid-competing-historical-time-rosters")
    try:
        left = verify_time_witness_roster_continuity(**left_inputs)
        right = verify_time_witness_roster_continuity(**right_inputs)
    except (ValueError, TypeError, KeyError):
        return _deny("invalid-competing-historical-time-rosters")
    if not (left["time_witness_roster_valid"] and right["time_witness_roster_valid"]):
        return _deny("unverified-competing-historical-time-rosters")
    if (left["historical_roster_sha256"] != right["historical_roster_sha256"]
            or left["historical_roster_revision"] != right["historical_roster_revision"]):
        return _deny("distinct-historical-rosters-not-a-fork")
    for field in ("tsa_certificate_sha256", "tsa_policy_oid",
                  "witness_signature_set_sha256"):
        if left[field] != right[field]:
            return _deny("distinct-time-window-subjects-not-a-fork")
    if left["time_anchor_sha256"] == right["time_anchor_sha256"]:
        return _deny("same-time-window-anchor-no-fork")
    return _deny("conflicting-historically-witnessed-time-anchors",
                 conflicting=True)
