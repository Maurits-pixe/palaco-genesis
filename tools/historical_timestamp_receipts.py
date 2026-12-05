#!/usr/bin/env python3
"""PALACO v2.4: independent, pinned Ed25519 timestamp receipt assessment.

Custom attestation format only; NOT RFC 3161, X.509, OCSP or CRL validation.
Trusted authority keys, validity intervals, revocations and clocks must come
from an independently authenticated rollback-resistant policy channel.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_historical_observation_v23",
    Path(__file__).with_name("historical_fork_observation_evidence.py"))
observation = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(observation)
registry = observation.registry
DOMAIN = b"PALACO-INDEPENDENT-TIMESTAMP-RECEIPT-V2.4\x00"
RECEIPT_FIELDS = frozenset({
    "schema_version", "observation_sha256", "authority_id",
    "issued_at_unix", "nonce_sha256"
})
ENTRY_FIELDS = frozenset({"receipt", "signature_hex"})
MAX_RECEIPTS = 16
MAX_BYTES = 4096


def _deny(reason):
    return registry._result(
        False, reason, timestamp_receipts_valid=False,
        historical_signing_time_proven=False, rfc3161_validated=False)


def verify_timestamped_historical_observation(
        observation_inputs, raw_receipts, independently_pinned_receipt_sha256s,
        authority_keys, authority_organizations, authority_validity_intervals,
        revoked_authorities, independent_cutoff_unix):
    """Verify signed timestamp claims *after* full v2.3 re-verification.

    Evidence only establishes that authenticated keys signed the supplied
    timestamp claims. It cannot prove the authorities' clocks or original
    witness signing time. No trust is issued and all results preserve HOLD.
    """
    if (type(observation_inputs) is not dict
            or set(observation_inputs) != {
                "historical_inputs", "observation_raw",
                "expected_observation_sha256", "independent_cutoff_unix",
                "observer_signatures", "observer_public_keys",
                "observer_organizations", "revoked_observers"}):
        return _deny("invalid-historical-observation-input")
    if (type(raw_receipts) is not list
            or not 2 <= len(raw_receipts) <= MAX_RECEIPTS
            or type(independently_pinned_receipt_sha256s) is not list
            or len(independently_pinned_receipt_sha256s) != len(raw_receipts)
            or type(authority_keys) is not dict
            or type(authority_organizations) is not dict
            or type(authority_validity_intervals) is not dict
            or type(revoked_authorities) not in (set, frozenset)
            or type(independent_cutoff_unix) is not int
            or not 1 <= independent_cutoff_unix <= 253402300799):
        return _deny("invalid-timestamp-authority-policy")
    # Bound all data before cryptographic work or any historical I/O.
    for raw, pin in zip(raw_receipts, independently_pinned_receipt_sha256s):
        if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES
                or type(pin) is not str or not registry.HEX64.fullmatch(pin)):
            return _deny("invalid-independent-timestamp-receipt-pins")
    if independent_cutoff_unix != observation_inputs["independent_cutoff_unix"]:
        return _deny("independent-timestamp-cutoff-mismatch")

    historic = observation.verify_historical_fork_observation(**observation_inputs)
    if not historic["historical_observation_valid"]:
        return _deny("historical-observation-" + historic["reason"])
    used_ids, used_keys, orgs, nonces = set(), set(), set(), set()
    times = []
    for raw, pin in zip(raw_receipts, independently_pinned_receipt_sha256s):
        try:
            entry = json.loads(raw.decode("utf-8"))
            if (type(entry) is not dict or set(entry) != ENTRY_FIELDS
                    or registry._canonical(entry) != raw):
                return _deny("noncanonical-timestamp-receipt")
            receipt = entry["receipt"]
            sig = entry["signature_hex"]
            if (type(receipt) is not dict or set(receipt) != RECEIPT_FIELDS
                    or receipt["schema_version"] != "2.4.0"
                    or receipt["observation_sha256"] !=
                    observation_inputs["expected_observation_sha256"]
                    or type(receipt["authority_id"]) is not str
                    or not registry.ID.fullmatch(receipt["authority_id"])
                    or type(receipt["issued_at_unix"]) is not int
                    or not 1 <= receipt["issued_at_unix"] <= independent_cutoff_unix
                    or type(receipt["nonce_sha256"]) is not str
                    or not registry.HEX64.fullmatch(receipt["nonce_sha256"])
                    or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
                return _deny("invalid-timestamp-receipt-fields")
            digest = hashlib.sha256(DOMAIN + raw).hexdigest()
        except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
            return _deny("invalid-timestamp-receipt-encoding")
        if digest != pin:
            return _deny("independent-timestamp-receipt-pin-mismatch")
        aid = receipt["authority_id"]
        key = authority_keys.get(aid)
        org = authority_organizations.get(aid)
        bounds = authority_validity_intervals.get(aid)
        if (aid in used_ids or aid in revoked_authorities
                or receipt["nonce_sha256"] in nonces):
            return _deny("duplicate-revoked-or-replayed-timestamp-authority")
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or type(bounds) not in (list, tuple) or len(bounds) != 2
                or any(type(v) is not int for v in bounds)
                or not 1 <= bounds[0] <= receipt["issued_at_unix"] <= bounds[1] <= 253402300799):
            return _deny("missing-or-invalid-timestamp-authority-trust")
        if key in used_keys:
            return _deny("duplicate-timestamp-authority-public-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + registry._canonical(receipt))
        except (ValueError, InvalidSignature):
            return _deny("invalid-timestamp-authority-signature")
        used_ids.add(aid)
        used_keys.add(key)
        nonces.add(receipt["nonce_sha256"])
        orgs.add(org)
        times.append(receipt["issued_at_unix"])
    if len(orgs) < 2:
        return _deny("insufficient-independent-timestamp-organizations")
    return registry._result(
        True, "independent-timestamp-claims-verified-not-rfc3161-or-creation-time",
        timestamp_receipts_valid=True, historical_signing_time_proven=False,
        rfc3161_validated=False, timestamp_authority_count=len(used_ids),
        timestamp_organization_count=len(orgs),
        earliest_claimed_time_unix=min(times),
        latest_claimed_time_unix=max(times),
        observation_sha256=observation_inputs["expected_observation_sha256"])
