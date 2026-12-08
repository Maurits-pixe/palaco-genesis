#!/usr/bin/env python3
"""PALACO v4.8 — independently witnessed historical archive egress checkpoints.

A separately pinned Ed25519 witness quorum signs the exact complete
v4.7 historical policy chain, including signed transition evidence.
Competing valid same-origin/same-revision policy histories quarantine.
No external publication completeness, trusted UTC or authorization.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_archive_egress_history_v47",
    Path(__file__).with_name("rfc3161_remote_archive_trust_history.py"))
history = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)
registry = history.registry

DOMAIN = b"PALACO-ARCHIVE-EGRESS-HISTORY-CHECKPOINT-V4.8\x00"
EVIDENCE_DOMAIN = b"PALACO-ARCHIVE-EGRESS-TRANSITION-EVIDENCE-V4.8\x00"
SEQUENCE_DOMAIN = b"PALACO-ARCHIVE-EGRESS-ORDERED-SEQUENCE-V4.8\x00"
MAX_MANIFEST = 8192
MAX_WITNESSES = 16
MANIFEST_KEYS = frozenset({
    "schema_version", "genesis_policy_sha256",
    "initial_previous_transition_sha256", "terminal_policy_sha256",
    "terminal_transition_sha256", "terminal_revision", "transition_count",
    "ordered_history_sha256", "transition_evidence_sha256"})
ARGS = frozenset({
    "history_inputs", "raw_checkpoint_manifest", "expected_checkpoint_sha256",
    "checkpoint_signatures", "witness_public_keys",
    "witness_organizations", "revoked_witnesses"})


def _deny(reason, conflicting=False):
    return {"independent_egress_checkpoint_valid": False,
            "historical_egress_checkpoint_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _manifest(verified, inputs):
    evidence = []
    for transition in inputs["transitions"]:
        evidence.append({
            "transition_sha256": transition["expected_transition_sha256"],
            "governance_signature_set_sha256": hashlib.sha256(
                EVIDENCE_DOMAIN + registry._canonical(
                    transition["transition_signatures"])).hexdigest(),
            "key_rotation_proofs_sha256": hashlib.sha256(
                EVIDENCE_DOMAIN + registry._canonical(
                    transition["archive_rotation_proofs"])).hexdigest()})
    return {
        "schema_version": "4.8.0",
        "genesis_policy_sha256": verified["genesis_policy_sha256"],
        "initial_previous_transition_sha256":
            verified["initial_previous_transition_sha256"],
        "terminal_policy_sha256": verified["terminal_policy_sha256"],
        "terminal_transition_sha256": verified["terminal_transition_sha256"],
        "terminal_revision": verified["terminal_revision"],
        "transition_count": verified["transition_count"],
        "ordered_history_sha256": hashlib.sha256(
            SEQUENCE_DOMAIN + registry._canonical(
                verified["verified_history"])).hexdigest(),
        "transition_evidence_sha256": hashlib.sha256(
            EVIDENCE_DOMAIN + registry._canonical(evidence)).hexdigest()
    }


def verify_independent_egress_history_checkpoint(
        history_inputs, raw_checkpoint_manifest, expected_checkpoint_sha256,
        checkpoint_signatures, witness_public_keys,
        witness_organizations, revoked_witnesses):
    """Quorum signs the exact reviewed history; no trust-root promotion."""
    if (type(history_inputs) is not dict or set(history_inputs) != history.CHAIN_KEYS
            or type(raw_checkpoint_manifest) is not bytes
            or not 1 <= len(raw_checkpoint_manifest) <= MAX_MANIFEST
            or type(expected_checkpoint_sha256) is not str
            or not registry.HEX64.fullmatch(expected_checkpoint_sha256)
            or type(checkpoint_signatures) is not list
            or not 2 <= len(checkpoint_signatures) <= MAX_WITNESSES
            or type(witness_public_keys) is not dict
            or type(witness_organizations) is not dict
            or type(revoked_witnesses) not in (set, frozenset)):
        return _deny("invalid-independent-egress-checkpoint-policy")
    try:
        submitted = json.loads(raw_checkpoint_manifest.decode("utf-8"))
        if (type(submitted) is not dict or set(submitted) != MANIFEST_KEYS
                or registry._canonical(submitted) != raw_checkpoint_manifest):
            return _deny("noncanonical-egress-checkpoint-manifest")
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-egress-checkpoint-manifest")
    digest = hashlib.sha256(DOMAIN + raw_checkpoint_manifest).hexdigest()
    if digest != expected_checkpoint_sha256:
        return _deny("independent-egress-checkpoint-pin-mismatch")
    verified = history.verify_historical_archive_egress_roster_chain(**history_inputs)
    if not verified["archive_egress_history_valid"]:
        return _deny("historical-egress-history-" + verified["reason"])
    if registry._canonical(submitted) != registry._canonical(
            _manifest(verified, history_inputs)):
        return _deny("egress-checkpoint-history-or-evidence-mismatch")

    forbidden_keys, forbidden_orgs = set(), set()
    for transition in history_inputs["transitions"]:
        for name in ("historical_trust_inputs", "proposed_trust_inputs"):
            trust = transition[name]
            forbidden_keys.update(trust["governance_keys"].values())
            forbidden_orgs.update(trust["governance_organizations"].values())
            policy = json.loads(trust["raw_trust_policy"].decode("utf-8"))
            forbidden_keys.update(policy["archive_signing_keys"].values())
            forbidden_orgs.update(policy["archive_organizations"].values())
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in checkpoint_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("malformed-egress-checkpoint-witness")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)):
            return _deny("invalid-egress-checkpoint-signature-format")
        if wid in seen_ids or wid in revoked_witnesses:
            return _deny("duplicate-or-revoked-egress-checkpoint-witness")
        public_key = witness_public_keys.get(wid)
        organization = witness_organizations.get(wid)
        if (type(public_key) is not str or not registry.HEX64.fullmatch(public_key)
                or type(organization) is not str
                or not registry.ID.fullmatch(organization)):
            return _deny("untrusted-egress-checkpoint-witness")
        if (public_key in forbidden_keys or public_key in seen_keys
                or organization in forbidden_orgs):
            return _deny("nonindependent-egress-checkpoint-witness")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
                bytes.fromhex(signature), DOMAIN + raw_checkpoint_manifest)
        except (InvalidSignature, ValueError):
            return _deny("invalid-egress-checkpoint-witness-signature")
        seen_ids.add(wid)
        seen_keys.add(public_key)
        seen_orgs.add(organization)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-egress-checkpoint-organizations")
    return {"independent_egress_checkpoint_valid": True,
            "historical_egress_checkpoint_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "independent-witnesses-verified-submitted-egress-history-no-global-proof",
            "checkpoint_sha256": digest,
            "genesis_policy_sha256": verified["genesis_policy_sha256"],
            "initial_previous_transition_sha256":
                verified["initial_previous_transition_sha256"],
            "terminal_policy_sha256": verified["terminal_policy_sha256"],
            "terminal_transition_sha256": verified["terminal_transition_sha256"],
            "terminal_revision": verified["terminal_revision"],
            "transition_count": verified["transition_count"],
            "witness_count": len(seen_ids),
            "witness_organization_count": len(seen_orgs)}


def inspect_independent_egress_history_checkpoint_fork(left_inputs, right_inputs):
    """Quarantine competing signed valid policy heads; not mere differing signatures."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-egress-checkpoints")
    try:
        left = verify_independent_egress_history_checkpoint(**left_inputs)
        right = verify_independent_egress_history_checkpoint(**right_inputs)
    except (ValueError, KeyError, TypeError):
        return _deny("malformed-competing-egress-checkpoints")
    if not (left["independent_egress_checkpoint_valid"]
            and right["independent_egress_checkpoint_valid"]):
        return _deny("unverified-competing-egress-checkpoints")
    if (left["genesis_policy_sha256"] != right["genesis_policy_sha256"]
            or left["initial_previous_transition_sha256"] !=
            right["initial_previous_transition_sha256"]):
        return _deny("different-egress-checkpoint-genesis")
    if left["terminal_policy_sha256"] == right["terminal_policy_sha256"]:
        return _deny("same-terminal-egress-policy-no-fork")
    fork = history.inspect_historical_archive_egress_chain_fork(
        left_inputs["history_inputs"], right_inputs["history_inputs"])
    if not fork["archive_egress_history_fork_detected"]:
        return _deny("different-valid-checkpoint-evidence-no-proven-policy-fork")
    return _deny("independently-witnessed-conflicting-egress-checkpoint-heads", True)
