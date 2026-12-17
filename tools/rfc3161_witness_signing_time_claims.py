#!/usr/bin/env python3
"""PALACO v3.4 — pinned independent witness signing-time receipt claims.

Each receipt binds BOTH v3.2 publication signatures and v3.3 historical
registry-binding signatures, including exact signature bytes/order.
This verifies authority assertions, NOT actual historical signature
creation time, RFC3161, X.509 or authoritative UTC. GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_publication_trust_v33",
    Path(__file__).with_name("rfc3161_publication_witness_trust_succession.py"))
trust = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trust)

registry = trust.registry
DOMAIN = b"PALACO-REVOCATION-WITNESS-SIGNING-TIME-CLAIM-V3.4\x00"
SET_DOMAIN = b"PALACO-REVOCATION-WITNESS-SIGNATURE-SET-V3.4\x00"
MAX_RECEIPTS = 16
MAX_BYTES = 4096
RECEIPT_FIELDS = frozenset({
    "schema_version", "publication_sha256",
    "witness_binding_sha256", "witness_signature_set_sha256",
    "authority_id", "claimed_observed_at_unix", "nonce_sha256"})
ENTRY_FIELDS = frozenset({"receipt", "signature_hex"})
TRUST_KEYS = frozenset({
    "publication_inputs", "historical_registry_raw", "proposed_registry_raw",
    "expected_historical_registry_sha256", "expected_proposed_registry_sha256",
    "governance_signatures", "governance_keys", "governance_organizations",
    "revoked_governors", "witness_registry_binding_signatures",
    "expected_witness_registry_binding_sha256"})


def _deny(reason):
    return {"signing_time_claim_receipts_valid": False,
            "historical_signing_time_proven": False, "rfc3161_validated": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _signature_set_digest(publication_inputs, binding_signatures):
    exact = {
        "publication_signatures": publication_inputs["witness_signatures"],
        "registry_binding_signatures": binding_signatures}
    return hashlib.sha256(SET_DOMAIN + registry._canonical(exact)).hexdigest()


def verify_independent_signing_time_claim_receipts(
        trust_inputs, raw_receipts, expected_receipt_sha256s,
        authority_keys, authority_organizations,
        authority_validity_intervals, revoked_authorities,
        independently_authenticated_cutoff_unix):
    """Verify signed claims and underlying v3.3 trust; never authorize time.

    All keys, claimed authority organizations, interval policy,
    revocations, receipt pins and cutoff require independent trusted
    custody. These inputs are NOT established by the verifier.
    """
    if (type(trust_inputs) is not dict or set(trust_inputs) != TRUST_KEYS
            or type(raw_receipts) is not list
            or not 2 <= len(raw_receipts) <= MAX_RECEIPTS
            or type(expected_receipt_sha256s) is not list
            or len(expected_receipt_sha256s) != len(raw_receipts)
            or type(authority_keys) is not dict
            or type(authority_organizations) is not dict
            or type(authority_validity_intervals) is not dict
            or type(revoked_authorities) not in (set, frozenset)
            or type(independently_authenticated_cutoff_unix) is not int
            or not 1 <= independently_authenticated_cutoff_unix <= 253402300799):
        return _deny("invalid-signing-time-claim-policy")
    for raw, pin in zip(raw_receipts, expected_receipt_sha256s):
        if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES
                or type(pin) is not str or not registry.HEX64.fullmatch(pin)):
            return _deny("missing-independent-signing-time-receipt-pins")
    previous = trust.verify_historical_publication_trust_succession(**trust_inputs)
    if not previous["publication_trust_succession_valid"]:
        return _deny("historical-publication-" + previous["reason"])
    sig_digest = _signature_set_digest(
        trust_inputs["publication_inputs"],
        trust_inputs["witness_registry_binding_signatures"])
    seen_ids, seen_keys, seen_orgs, seen_nonces, claimed_times = (
        set(), set(), set(), set(), [])
    for raw, pin in zip(raw_receipts, expected_receipt_sha256s):
        try:
            entry = json.loads(raw.decode("utf-8"))
            if (type(entry) is not dict or set(entry) != ENTRY_FIELDS
                    or registry._canonical(entry) != raw):
                return _deny("noncanonical-signing-time-claim-receipt")
            receipt = entry["receipt"]
            sig = entry["signature_hex"]
            if (type(receipt) is not dict or set(receipt) != RECEIPT_FIELDS
                    or receipt["schema_version"] != "3.4.0"
                    or receipt["publication_sha256"] != previous["publication_sha256"]
                    or receipt["witness_binding_sha256"] != previous["witness_binding_sha256"]
                    or receipt["witness_signature_set_sha256"] != sig_digest
                    or type(receipt["authority_id"]) is not str
                    or not registry.ID.fullmatch(receipt["authority_id"])
                    or type(receipt["claimed_observed_at_unix"]) is not int
                    or not 1 <= receipt["claimed_observed_at_unix"]
                    <= independently_authenticated_cutoff_unix
                    or type(receipt["nonce_sha256"]) is not str
                    or not registry.HEX64.fullmatch(receipt["nonce_sha256"])
                    or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
                return _deny("signing-time-claim-fields-or-history-mismatch")
        except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
            return _deny("malformed-signing-time-claim-receipt")
        if hashlib.sha256(DOMAIN + raw).hexdigest() != pin:
            return _deny("independent-signing-time-receipt-pin-mismatch")
        authority = receipt["authority_id"]
        key = authority_keys.get(authority)
        org = authority_organizations.get(authority)
        interval = authority_validity_intervals.get(authority)
        if (authority in seen_ids or authority in revoked_authorities
                or receipt["nonce_sha256"] in seen_nonces):
            return _deny("duplicate-revoked-or-replayed-time-authority")
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or type(interval) not in (list, tuple) or len(interval) != 2
                or any(type(t) is not int for t in interval)
                or not 1 <= interval[0]
                <= receipt["claimed_observed_at_unix"] <= interval[1]
                <= 253402300799):
            return _deny("missing-or-invalid-time-authority-trust")
        if key in seen_keys:
            return _deny("duplicate-time-authority-signing-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + registry._canonical(receipt))
        except (InvalidSignature, ValueError):
            return _deny("invalid-signing-time-authority-signature")
        seen_ids.add(authority)
        seen_keys.add(key)
        seen_orgs.add(org)
        seen_nonces.add(receipt["nonce_sha256"])
        claimed_times.append(receipt["claimed_observed_at_unix"])
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-time-authority-organizations")
    return {"signing_time_claim_receipts_valid": True,
            "historical_signing_time_proven": False, "rfc3161_validated": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "signed-observation-claims-only-no-signature-creation-time-proof",
            "witness_signature_set_sha256": sig_digest,
            "witness_binding_sha256": previous["witness_binding_sha256"],
            "publication_sha256": previous["publication_sha256"],
            "earliest_claimed_observation_unix": min(claimed_times),
            "latest_claimed_observation_unix": max(claimed_times),
            "claim_authority_count": len(seen_ids),
            "claim_organization_count": len(seen_orgs)}
