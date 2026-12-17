#!/usr/bin/env python3
"""PALACO v3.7 — independently signed TSA policy-window anchor quorum.

Checks v3.6 end-to-end before a two-organization Ed25519 quorum confirms
the exact, externally pinned window statement. Signed observation is NOT
proof of objective UTC nor witness signature creation chronology.
Always GO-13 HOLD/DENY. No mutation.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_tsa_time_policy_v36",
    Path(__file__).with_name("rfc3161_tsa_time_policy_review.py"))
policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(policy)

registry = policy.binding.claims.registry
DOMAIN = b"PALACO-INDEPENDENT-TSA-WINDOW-WITNESSES-V3.7\x00"
MAX_RAW = 4096
MAX_WITNESSES = 16
POLICY_KEYS = frozenset({
    "historical_publication_inputs", "tsa_gate_inputs", "ocsp_der",
    "expected_ocsp_sha256", "expected_tsa_policy_oid",
    "expected_tsa_policy_sha256", "trusted_window_start_unix",
    "trusted_window_end_unix", "independent_time_anchor_sha256"})
STATEMENT_KEYS = frozenset({
    "schema_version", "time_anchor_sha256", "tsa_policy_oid",
    "window_start_unix", "window_end_unix", "tsa_certificate_sha256",
    "witness_signature_set_sha256", "claimed_gen_time_unix"})


def _deny(reason, conflicting=False):
    return {"independent_time_witness_quorum_valid": False,
            "time_window_split_view_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _statement(inputs, verified):
    return {
        "schema_version": "3.7.0",
        "time_anchor_sha256": inputs["independent_time_anchor_sha256"],
        "tsa_policy_oid": verified["tsa_policy_oid"],
        "window_start_unix": inputs["trusted_window_start_unix"],
        "window_end_unix": inputs["trusted_window_end_unix"],
        "tsa_certificate_sha256": inputs["tsa_gate_inputs"]["expected_tsa_certificate_sha256"],
        "witness_signature_set_sha256": verified["witness_signature_set_sha256"],
        "claimed_gen_time_unix": verified["claimed_gen_time_unix"]
    }


def verify_independent_time_window_witness_quorum(
        policy_inputs, raw_window_statement, expected_statement_sha256,
        witness_signatures, trusted_witness_keys, witness_organizations,
        revoked_witnesses):
    """Authenticated signatures on the *exact verified* v3.6 time window.

    Pins, witness roster/organizations, revocations and historical trust
    remain external authenticated, rollback-resistant policy assumptions.
    """
    if (type(policy_inputs) is not dict or set(policy_inputs) != POLICY_KEYS
            or type(raw_window_statement) is not bytes
            or not 1 <= len(raw_window_statement) <= MAX_RAW
            or type(expected_statement_sha256) is not str
            or not registry.HEX64.fullmatch(expected_statement_sha256)
            or type(witness_signatures) is not list
            or not 2 <= len(witness_signatures) <= MAX_WITNESSES
            or type(trusted_witness_keys) is not dict
            or type(witness_organizations) is not dict
            or type(revoked_witnesses) not in (set, frozenset)):
        return _deny("invalid-independent-window-witness-policy")
    try:
        stmt = json.loads(raw_window_statement.decode("utf-8"))
        if (type(stmt) is not dict or set(stmt) != STATEMENT_KEYS
                or registry._canonical(stmt) != raw_window_statement):
            return _deny("noncanonical-window-witness-statement")
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-window-witness-statement")
    digest = hashlib.sha256(DOMAIN + raw_window_statement).hexdigest()
    if digest != expected_statement_sha256:
        return _deny("independent-window-statement-pin-mismatch")
    verified = policy.verify_independent_tsa_time_policy(**policy_inputs)
    if not verified["tsa_time_policy_review_valid"]:
        return _deny("tsa-time-policy-" + verified["reason"])
    if registry._canonical(stmt) != registry._canonical(
            _statement(policy_inputs, verified)):
        return _deny("window-statement-verified-time-mismatch")
    identities, keys, organizations = set(), set(), set()
    for entry in witness_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("invalid-window-witness-entry")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)):
            return _deny("invalid-window-signature-encoding")
        if wid in identities or wid in revoked_witnesses:
            return _deny("duplicate-or-revoked-time-witness")
        key = trusted_witness_keys.get(wid)
        org = witness_organizations.get(wid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-authenticated-time-witness")
        if key in keys:
            return _deny("reused-time-witness-signing-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + raw_window_statement)
        except (InvalidSignature, ValueError):
            return _deny("invalid-time-witness-signature")
        identities.add(wid)
        keys.add(key)
        organizations.add(org)
    if len(organizations) < 2:
        return _deny("insufficient-independent-time-witness-organizations")
    return {"independent_time_witness_quorum_valid": True,
            "time_window_split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "independent-witnesses-signed-tsa-window-claim-not-utc-proof",
            "statement_sha256": digest,
            "time_anchor_sha256": stmt["time_anchor_sha256"],
            "witness_signature_set_sha256": stmt["witness_signature_set_sha256"],
            "claimed_gen_time_unix": stmt["claimed_gen_time_unix"],
            "tsa_policy_oid": stmt["tsa_policy_oid"],
            "tsa_certificate_sha256": stmt["tsa_certificate_sha256"],
            "window_start_unix": stmt["window_start_unix"],
            "window_end_unix": stmt["window_end_unix"],
            "witness_count": len(identities),
            "witness_organization_count": len(organizations)}


def inspect_time_window_split_view(left_inputs, right_inputs):
    """Only detect a conflict when valid, independent same-subject evidence exists."""
    if type(left_inputs) is not dict or type(right_inputs) is not dict:
        return _deny("invalid-competing-time-window-inputs")
    try:
        left = verify_independent_time_window_witness_quorum(**left_inputs)
        right = verify_independent_time_window_witness_quorum(**right_inputs)
    except (ValueError, KeyError, TypeError):
        return _deny("invalid-competing-time-window-inputs")
    if not (left["independent_time_witness_quorum_valid"]
            and right["independent_time_witness_quorum_valid"]):
        return _deny("unverified-competing-time-window-evidence")
    for key in ("witness_signature_set_sha256", "tsa_policy_oid",
                "tsa_certificate_sha256"):
        if left[key] != right[key]:
            return _deny("different-time-window-subjects")
    if left["time_anchor_sha256"] == right["time_anchor_sha256"]:
        return _deny("no-competing-time-window-anchors")
    # Two distinct well-signed anchors for the same token are suspect.
    # This cannot prove either anchor is authentic UTC.
    return _deny("independently-witnessed-conflicting-time-window-anchors",
                 conflicting=True)
