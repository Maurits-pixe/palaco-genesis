#!/usr/bin/env python3
"""PALACO INDUSTRIE v2.2 — historical fork-witness trust evaluation.

Verifies a pinned historical registry and a governance-signed successor,
then checks fork signatures ONLY against the historical registry. A
separately authenticated binding links the exact fork statement to the
historical trust snapshot. This does NOT prove signature creation time.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_witness_trust_registry_v21",
    Path(__file__).with_name("witness_trust_registry_continuity.py"))
registry = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(registry)

_spec2 = importlib.util.spec_from_file_location(
    "palaco_fork_witness_v20_historical",
    Path(__file__).with_name("review_session_fork_witnesses.py"))
witness = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(witness)

BINDING_DOMAIN = b"PALACO-HISTORICAL-FORK-WITNESS-REGISTRY-BINDING-V2.2\x00"
BINDING_FIELDS = frozenset({
    "schema_version", "historical_registry_sha256",
    "historical_registry_revision", "fork_statement_sha256",
})
MAX_BINDING_BYTES = 4096


def _deny(reason):
    return registry._result(False, reason, historical_witness_valid=False)


def _binding(historical_digest, historical_revision, fork_digest):
    return {"schema_version": "2.2.0",
            "historical_registry_sha256": historical_digest,
            "historical_registry_revision": historical_revision,
            "fork_statement_sha256": fork_digest}


def verify_historical_fork_witness_trust(
        previous_registry_raw, current_registry_raw,
        expected_previous_registry_sha256, expected_current_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors, raw_historical_binding,
        expected_historical_binding_sha256,
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin,
        witness_signatures):
    """Review a fork using *historical* witness trust, never present-day trust.

    Pins, governance roots/revocations, and historical binding pin MUST
    come from independent authenticated rollback-resistant custody.
    """
    if (type(expected_historical_binding_sha256) is not str
            or not registry.HEX64.fullmatch(expected_historical_binding_sha256)):
        return _deny("missing-independent-historical-binding-pin")
    if (type(raw_historical_binding) is not bytes
            or not 1 <= len(raw_historical_binding) <= MAX_BINDING_BYTES):
        return _deny("invalid-historical-binding-byte-budget")
    reviewed = registry.verify_witness_trust_registry_transition(
        previous_registry_raw, current_registry_raw,
        expected_previous_registry_sha256, expected_current_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors)
    if not reviewed["registry_transition_valid"]:
        return _deny("registry-" + reviewed["reason"])
    try:
        # The historical registry is the one independently pinned as the
        # PREDECESSOR to the authenticated governance transition.
        old = registry._decode(previous_registry_raw)
        payload = witness._payload(
            predecessor_head, predecessor_count,
            candidate_a_head, candidate_a_count, candidate_a_evidence_pin,
            candidate_b_head, candidate_b_count, candidate_b_evidence_pin)
        fork_digest = hashlib.sha256(
            witness.DOMAIN + witness._canonical(payload)).hexdigest()
        expected = _binding(
            expected_previous_registry_sha256, old["revision"], fork_digest)
        supplied = json.loads(raw_historical_binding.decode("utf-8"))
        if (type(supplied) is not dict or set(supplied) != BINDING_FIELDS
                or registry._canonical(supplied) != raw_historical_binding):
            return _deny("noncanonical-historical-binding")
        if registry._canonical(supplied) != registry._canonical(expected):
            return _deny("historical-fork-registry-binding-mismatch")
        digest = hashlib.sha256(
            BINDING_DOMAIN + raw_historical_binding).hexdigest()
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("invalid-historical-binding-encoding")
    if digest != expected_historical_binding_sha256:
        return _deny("historical-binding-independent-pin-mismatch")

    historic = old["members"]
    historical_keys = {name: data["key_hex"] for name, data in historic.items()}
    historical_orgs = {name: data["organization"] for name, data in historic.items()}
    verified = witness.verify_independent_fork_witnesses(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin,
        witness_signatures, historical_keys, historical_orgs,
        set(old["revoked_ids"]))
    if not verified["fork_witness_valid"]:
        return _deny("historical-witness-" + verified["reason"])
    return registry._result(
        True, "historical-trust-fork-review-only-no-time-attestation",
        historical_witness_valid=True,
        historical_registry_revision=old["revision"],
        historical_registry_sha256=expected_previous_registry_sha256,
        current_registry_sha256=expected_current_registry_sha256,
        historical_binding_sha256=digest, witness_count=verified["witness_count"],
        conflicting_successors=True)
