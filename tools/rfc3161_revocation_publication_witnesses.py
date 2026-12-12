#!/usr/bin/env python3
"""PALACO v3.2 — independently signed revocation history publication receipts.

Read-only, two independent Ed25519 witness organizations on the exact
v3.1 verified history head. Public keys, organizations, revocations and
publication digest pin MUST be authenticated outside this module.
A signed observation is not a trusted UTC timestamp or global completeness.
"""
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_revocation_history_v31",
    Path(__file__).with_name("rfc3161_revocation_history_checkpoints.py"))
history = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)

DOMAIN = b"PALACO-REVOCATION-PUBLICATION-WITNESSES-V3.2\x00"
MAX_RECEIPT_BYTES = 4096
MAX_WITNESSES = 16
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX128 = re.compile(r"[0-9a-f]{128}\Z")
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
FIELDS = frozenset({
    "schema_version", "genesis_checkpoint_sha256",
    "terminal_checkpoint_sha256", "snapshot_count", "terminal_crl_number"
})


def _deny(reason, conflicting=False):
    return {"publication_witnesses_valid": False, "split_view_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _statement(verified):
    return {
        "schema_version": "3.2.0",
        "genesis_checkpoint_sha256": verified["genesis_checkpoint_sha256"],
        "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
        "snapshot_count": verified["snapshot_count"],
        "terminal_crl_number": verified["terminal_crl_number"]
    }


def verify_independent_publication_witnesses(
        history_inputs, raw_publication_statement, expected_publication_sha256,
        witness_signatures, trusted_witness_keys, witness_organizations,
        revoked_witnesses):
    """Revalidate v3.1 and accept at least two unique trusted organizations."""
    if (type(history_inputs) is not dict
            or set(history_inputs) not in (
                frozenset({"snapshots", "transition_anchors",
                           "expected_genesis_checkpoint_sha256",
                           "expected_terminal_checkpoint_sha256"}),
                frozenset({"snapshots", "transition_anchors",
                           "expected_genesis_checkpoint_sha256",
                           "expected_terminal_checkpoint_sha256",
                           "initial_sequence"}))
            or type(raw_publication_statement) is not bytes
            or not 1 <= len(raw_publication_statement) <= MAX_RECEIPT_BYTES
            or type(expected_publication_sha256) is not str
            or not HEX64.fullmatch(expected_publication_sha256)
            or type(witness_signatures) is not list
            or not 2 <= len(witness_signatures) <= MAX_WITNESSES
            or type(trusted_witness_keys) is not dict
            or type(witness_organizations) is not dict
            or type(revoked_witnesses) not in (set, frozenset)):
        return _deny("invalid-or-unanchored-publication-policy")
    try:
        statement = json.loads(raw_publication_statement.decode("utf-8"))
        if (type(statement) is not dict or set(statement) != FIELDS
                or history.succession._canonical(statement) != raw_publication_statement):
            return _deny("noncanonical-publication-statement")
        pin = hashlib.sha256(DOMAIN + raw_publication_statement).hexdigest()
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-publication-statement")
    if pin != expected_publication_sha256:
        return _deny("independent-publication-pin-mismatch")
    verified = history.verify_revocation_history_checkpoints(**history_inputs)
    if not verified["revocation_history_valid"]:
        return _deny("historical-checkpoint-" + verified["reason"])
    if history.succession._canonical(statement) != history.succession._canonical(
            _statement(verified)):
        return _deny("publication-statement-history-mismatch")

    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in witness_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("malformed-publication-witness-entry")
        wid, sig = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not ID.fullmatch(wid)
                or type(sig) is not str or not HEX128.fullmatch(sig)):
            return _deny("invalid-publication-signature-encoding")
        if wid in seen_ids or wid in revoked_witnesses:
            return _deny("duplicate-or-revoked-publication-witness")
        key = trusted_witness_keys.get(wid)
        org = witness_organizations.get(wid)
        if (type(key) is not str or not HEX64.fullmatch(key)
                or type(org) is not str or not ID.fullmatch(org)):
            return _deny("missing-authenticated-witness-identity")
        if key in seen_keys:
            return _deny("duplicate-publication-signing-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + raw_publication_statement)
        except (ValueError, InvalidSignature):
            return _deny("invalid-publication-witness-signature")
        seen_ids.add(wid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-publication-organizations")
    return {
        "publication_witnesses_valid": True, "split_view_detected": False,
        "rfc3161_validated": False, "historical_signing_time_proven": False,
        "authorization_granted": False, "release_gate": "HOLD",
        "state": "pending-review",
        "reason": "two-independent-witnesses-attested-supplied-head-not-global-publication",
        "genesis_checkpoint_sha256": verified["genesis_checkpoint_sha256"],
        "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
        "snapshot_count": verified["snapshot_count"],
        "terminal_crl_number": verified["terminal_crl_number"],
        "publication_sha256": pin,
        "witness_count": len(seen_ids),
        "witness_organization_count": len(seen_orgs)
    }


def inspect_witnessed_publication_split_view(left_inputs, right_inputs):
    """Quarantine valid witnessed competing heads at the same CRL revision."""
    if type(left_inputs) is not dict or type(right_inputs) is not dict:
        return _deny("invalid-competing-publication-inputs")
    try:
        left = verify_independent_publication_witnesses(**left_inputs)
        right = verify_independent_publication_witnesses(**right_inputs)
    except (TypeError, KeyError, ValueError):
        return _deny("invalid-competing-publication-inputs")
    if not left["publication_witnesses_valid"] or not right["publication_witnesses_valid"]:
        return _deny("unverified-competing-publications")
    if left["genesis_checkpoint_sha256"] != right["genesis_checkpoint_sha256"]:
        return _deny("different-publication-genesis")
    if (left["snapshot_count"] != right["snapshot_count"]
            or left["terminal_crl_number"] != right["terminal_crl_number"]):
        return _deny("distinct-revisions-not-a-publication-split")
    if left["terminal_checkpoint_sha256"] == right["terminal_checkpoint_sha256"]:
        return _deny("no-conflicting-publication-heads")
    return _deny("independently-witnessed-revocation-split-view", conflicting=True)
