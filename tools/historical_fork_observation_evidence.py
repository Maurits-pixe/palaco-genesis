#!/usr/bin/env python3
"""PALACO v2.3: independently witnessed historical signature observation.

An observer signs a claimed observation time, NOT cryptographic proof of
signature creation time. The observer identities, public keys, clock policy,
cutoff and evidence pins must be authenticated outside this module.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_historical_fork_witness_v22",
    Path(__file__).with_name("historical_fork_witness_trust.py"))
historical = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(historical)
registry = historical.registry

OBSERVATION_DOMAIN = b"PALACO-HISTORICAL-WITNESS-OBSERVATION-V2.3\x00"
WITNESS_SET_DOMAIN = b"PALACO-HISTORICAL-WITNESS-SIGNATURE-SET-V2.3\x00"
FIELDS = frozenset({
    "schema_version", "historical_registry_sha256", "historical_binding_sha256",
    "witness_signatures_sha256", "observed_at_unix", "claim"
})
SIGNED_FIELDS = frozenset({"observer_id", "signature_hex"})
MAX_OBSERVATION = 4096
MAX_OBSERVERS = 16


def _deny(reason):
    return registry._result(
        False, reason, historical_observation_valid=False,
        historical_signing_time_proven=False)


def _expected_observation(inputs, observed_at):
    signature_raw = registry._canonical(inputs["witness_signatures"])
    return {
        "schema_version": "2.3.0",
        "historical_registry_sha256": inputs["expected_previous_registry_sha256"],
        "historical_binding_sha256": inputs["expected_historical_binding_sha256"],
        "witness_signatures_sha256": hashlib.sha256(
            WITNESS_SET_DOMAIN + signature_raw).hexdigest(),
        "observed_at_unix": observed_at,
        "claim": "witness-signatures-observed-no-creation-time-proof"
    }


def verify_historical_fork_observation(
        historical_inputs, observation_raw, expected_observation_sha256,
        independent_cutoff_unix, observer_signatures, observer_public_keys,
        observer_organizations, revoked_observers):
    """Review v2.2 historical trust followed by two signed observations.

    The externally pinned cutoff and observer time assertion are trust
    assumptions; this API cannot assert when a witness signature was made.
    """
    if (type(historical_inputs) is not dict
            or set(historical_inputs) != {
                "previous_registry_raw", "current_registry_raw",
                "expected_previous_registry_sha256", "expected_current_registry_sha256",
                "governance_signatures", "governance_keys",
                "governance_organizations", "revoked_governors",
                "raw_historical_binding", "expected_historical_binding_sha256",
                "predecessor_db", "predecessor_head", "predecessor_count",
                "candidate_a_db", "candidate_a_head", "candidate_a_count",
                "candidate_a_evidence", "candidate_a_evidence_pin",
                "candidate_b_db", "candidate_b_head", "candidate_b_count",
                "candidate_b_evidence", "candidate_b_evidence_pin",
                "witness_signatures"}):
        return _deny("invalid-historical-review-input")
    if (type(expected_observation_sha256) is not str
            or not registry.HEX64.fullmatch(expected_observation_sha256)
            or type(independent_cutoff_unix) is not int
            or not 1 <= independent_cutoff_unix <= 253402300799):
        return _deny("missing-independent-observation-pins")
    if (type(observation_raw) is not bytes
            or not 1 <= len(observation_raw) <= MAX_OBSERVATION
            or type(observer_signatures) is not list
            or not 2 <= len(observer_signatures) <= MAX_OBSERVERS
            or type(observer_public_keys) is not dict
            or type(observer_organizations) is not dict
            or type(revoked_observers) not in (set, frozenset)):
        return _deny("invalid-observation-evidence-policy")
    try:
        # Exact byte equality rejects alternative JSON encodings and
        # duplicated keys, while avoiding lenient Python scalar equality.
        statement = json.loads(observation_raw.decode("utf-8"))
        if (type(statement) is not dict or set(statement) != FIELDS
                or registry._canonical(statement) != observation_raw):
            return _deny("noncanonical-observation-evidence")
        timestamp = statement["observed_at_unix"]
        if (type(timestamp) is not int or not 1 <= timestamp <= independent_cutoff_unix):
            return _deny("observation-after-independent-cutoff")
        expected = _expected_observation(historical_inputs, timestamp)
        if registry._canonical(statement) != registry._canonical(expected):
            return _deny("historical-observation-binding-mismatch")
        digest = hashlib.sha256(OBSERVATION_DOMAIN + observation_raw).hexdigest()
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        return _deny("invalid-observation-evidence-encoding")
    if digest != expected_observation_sha256:
        return _deny("independent-observation-pin-mismatch")

    # Re-run the FULL historical chain rather than trusting a boolean
    # supplied by the caller or a prior review.
    historic = historical.verify_historical_fork_witness_trust(**historical_inputs)
    if not historic["historical_witness_valid"]:
        return _deny("historical-review-" + historic["reason"])
    ids, keys, orgs = set(), set(), set()
    for entry in observer_signatures:
        if type(entry) is not dict or set(entry) != SIGNED_FIELDS:
            return _deny("invalid-observer-signature-entry")
        oid, sig = entry["observer_id"], entry["signature_hex"]
        if (type(oid) is not str or not registry.ID.fullmatch(oid)
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
            return _deny("invalid-observer-signature-encoding")
        if oid in ids or oid in revoked_observers:
            return _deny("duplicate-or-revoked-observer")
        key = observer_public_keys.get(oid)
        org = observer_organizations.get(oid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-independent-observer-trust")
        if key in keys:
            return _deny("duplicate-observer-signing-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), OBSERVATION_DOMAIN + observation_raw)
        except (ValueError, InvalidSignature):
            return _deny("invalid-observer-signature")
        ids.add(oid)
        keys.add(key)
        orgs.add(org)
    if len(orgs) < 2:
        return _deny("insufficient-independent-observer-organizations")
    return registry._result(
        True, "independent-observation-attested-not-signature-creation-time",
        historical_observation_valid=True,
        historical_signing_time_proven=False,
        observed_at_unix=timestamp,
        independent_cutoff_unix=independent_cutoff_unix,
        observer_count=len(ids), observer_organization_count=len(orgs),
        observation_sha256=digest, conflicting_successors=True)
