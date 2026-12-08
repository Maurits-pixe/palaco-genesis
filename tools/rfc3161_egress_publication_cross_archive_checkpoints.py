#!/usr/bin/env python3
"""PALACO v5.1 — independent witnesses over full publication history.

A separately pinned Ed25519 quorum signs the complete, reverified v5.0
publication sequence and cryptographic witness/archival signature evidence.
Two independently attested archive views are compared under the same
genesis. Real competing policy histories are quarantined; divergent
witness succession is reported separately. Read-only DRAFT/HOLD/DENY.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_historical_egress_publication_v50",
    Path(__file__).with_name("rfc3161_egress_publication_history.py"))
history = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)
registry = history.registry

DOMAIN = b"PALACO-HISTORICAL-EGRESS-PUBLICATION-CHECKPOINT-V5.1\x00"
SEQUENCE_DOMAIN = b"PALACO-HISTORICAL-EGRESS-PUBLICATION-SEQUENCE-V5.1\x00"
SIGNATURE_DOMAIN = b"PALACO-HISTORICAL-EGRESS-PUBLICATION-SIGNATURES-V5.1\x00"
MAX_MANIFEST_BYTES = 8192
MAX_WITNESSES = 16
MANIFEST_KEYS = frozenset({
    "schema_version", "initial_previous_publication_sha256",
    "genesis_witness_roster_sha256", "genesis_policy_sha256",
    "terminal_publication_sha256", "terminal_witness_roster_sha256",
    "terminal_witness_revision", "terminal_policy_sha256",
    "publication_count", "ordered_publications_sha256",
    "ordered_signing_evidence_sha256"})
ARGS = frozenset({
    "history_inputs", "raw_checkpoint_manifest", "expected_checkpoint_sha256",
    "checkpoint_signatures", "witness_public_keys",
    "witness_organizations", "revoked_witnesses"})


def _deny(reason, conflicting=False, witness_conflict=False):
    return {"independent_publication_history_checkpoint_valid": False,
            "cross_archive_policy_split_view_detected": conflicting,
            "cross_archive_witness_conflict_detected": witness_conflict,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _manifest(verified, inputs):
    evidence = []
    for package in inputs["publications"]:
        evidence.append({
            "publication_sha256": package["expected_publication_sha256"],
            "checkpoint_sha256": package["checkpoint_inputs"]["expected_checkpoint_sha256"],
            "checkpoint_signatures_sha256": hashlib.sha256(
                SIGNATURE_DOMAIN + registry._canonical(
                    package["checkpoint_inputs"]["checkpoint_signatures"])).hexdigest(),
            "old_roster_signatures_sha256": hashlib.sha256(
                SIGNATURE_DOMAIN + registry._canonical(
                    package["historical_transition_signatures"])).hexdigest(),
            "new_roster_signatures_sha256": hashlib.sha256(
                SIGNATURE_DOMAIN + registry._canonical(
                    package["proposed_transition_signatures"])).hexdigest(),
            "publication_signatures_sha256": hashlib.sha256(
                SIGNATURE_DOMAIN + registry._canonical(
                    package["publication_signatures"])).hexdigest()})
    return {
        "schema_version": "5.1.0",
        "initial_previous_publication_sha256":
            verified["initial_previous_publication_sha256"],
        "genesis_witness_roster_sha256":
            verified["genesis_witness_roster_sha256"],
        "genesis_policy_sha256": verified["genesis_policy_sha256"],
        "terminal_publication_sha256": verified["terminal_publication_sha256"],
        "terminal_witness_roster_sha256":
            verified["terminal_witness_roster_sha256"],
        "terminal_witness_revision": verified["terminal_witness_revision"],
        "terminal_policy_sha256": verified["terminal_policy_sha256"],
        "publication_count": verified["publication_count"],
        "ordered_publications_sha256": hashlib.sha256(
            SEQUENCE_DOMAIN + registry._canonical(
                verified["verified_publications"])).hexdigest(),
        "ordered_signing_evidence_sha256": hashlib.sha256(
            SIGNATURE_DOMAIN + registry._canonical(evidence)).hexdigest()}


def verify_independent_publication_history_checkpoint(
        history_inputs, raw_checkpoint_manifest, expected_checkpoint_sha256,
        checkpoint_signatures, witness_public_keys,
        witness_organizations, revoked_witnesses):
    """Verify an externally pinned, independently witnessed v5.0 history."""
    if (type(history_inputs) is not dict or set(history_inputs) != history.CHAIN_KEYS
            or type(raw_checkpoint_manifest) is not bytes
            or not 1 <= len(raw_checkpoint_manifest) <= MAX_MANIFEST_BYTES
            or type(expected_checkpoint_sha256) is not str
            or not registry.HEX64.fullmatch(expected_checkpoint_sha256)
            or type(checkpoint_signatures) is not list
            or not 2 <= len(checkpoint_signatures) <= MAX_WITNESSES
            or type(witness_public_keys) is not dict
            or type(witness_organizations) is not dict
            or type(revoked_witnesses) not in (set, frozenset)):
        return _deny("invalid-historical-publication-checkpoint-policy")
    try:
        submitted = json.loads(raw_checkpoint_manifest.decode("utf-8"))
        if (type(submitted) is not dict or set(submitted) != MANIFEST_KEYS
                or registry._canonical(submitted) != raw_checkpoint_manifest):
            return _deny("noncanonical-historical-publication-checkpoint")
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-historical-publication-checkpoint")
    digest = hashlib.sha256(DOMAIN + raw_checkpoint_manifest).hexdigest()
    if digest != expected_checkpoint_sha256:
        return _deny("independent-publication-checkpoint-pin-mismatch")
    try:
        verified = history.verify_historical_egress_publication_and_witness_chain(
            **history_inputs)
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError):
        return _deny("malformed-underlying-publication-history")
    if not verified["egress_publication_history_valid"]:
        return _deny("invalid-underlying-publication-history-" + verified["reason"])
    if registry._canonical(submitted) != registry._canonical(
            _manifest(verified, history_inputs)):
        return _deny("historical-publication-checkpoint-evidence-mismatch")

    prohibited_keys, prohibited_orgs = set(), set()
    for package in history_inputs["publications"]:
        for key in ("raw_historical_roster", "raw_proposed_roster"):
            roster = history.publication._decode_roster(package[key])
            prohibited_keys.update(m["public_key_hex"]
                                   for m in roster["members"].values())
            prohibited_orgs.update(m["organization_id"]
                                   for m in roster["members"].values())
        prohibited_keys.update(package["publication_keys"].values())
        prohibited_orgs.update(package["publication_organizations"].values())
        checkpoint = package["checkpoint_inputs"]
        for transition in checkpoint["history_inputs"]["transitions"]:
            for name in ("historical_trust_inputs", "proposed_trust_inputs"):
                trust = transition[name]
                prohibited_keys.update(trust["governance_keys"].values())
                prohibited_orgs.update(trust["governance_organizations"].values())
                policy = json.loads(trust["raw_trust_policy"].decode("utf-8"))
                prohibited_keys.update(policy["archive_signing_keys"].values())
                prohibited_orgs.update(policy["archive_organizations"].values())
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in checkpoint_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("malformed-publication-checkpoint-witness")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)
                or wid in seen_ids or wid in revoked_witnesses):
            return _deny("duplicate-or-revoked-publication-checkpoint-witness")
        key = witness_public_keys.get(wid)
        org = witness_organizations.get(wid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or key in seen_keys or key in prohibited_keys
                or org in prohibited_orgs):
            return _deny("nonindependent-publication-checkpoint-witness")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + raw_checkpoint_manifest)
        except (InvalidSignature, ValueError):
            return _deny("invalid-publication-checkpoint-witness-signature")
        seen_ids.add(wid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-publication-checkpoint-organizations")
    return {"independent_publication_history_checkpoint_valid": True,
            "cross_archive_policy_split_view_detected": False,
            "cross_archive_witness_conflict_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "quorum-attested-submitted-publication-history-not-global-completeness",
            "checkpoint_sha256": digest,
            "initial_previous_publication_sha256":
                verified["initial_previous_publication_sha256"],
            "genesis_witness_roster_sha256":
                verified["genesis_witness_roster_sha256"],
            "genesis_policy_sha256": verified["genesis_policy_sha256"],
            "terminal_publication_sha256":
                verified["terminal_publication_sha256"],
            "terminal_witness_roster_sha256":
                verified["terminal_witness_roster_sha256"],
            "terminal_witness_revision": verified["terminal_witness_revision"],
            "terminal_policy_sha256": verified["terminal_policy_sha256"],
            "publication_count": verified["publication_count"],
            "witness_organization_count": len(seen_orgs)}


def inspect_cross_archive_publication_checkpoint_consistency(left_inputs, right_inputs):
    """Verify both archive views independently; quarantine proven shared-origin forks."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-publication-checkpoint-evidence")
    left = verify_independent_publication_history_checkpoint(**left_inputs)
    right = verify_independent_publication_history_checkpoint(**right_inputs)
    if not (left["independent_publication_history_checkpoint_valid"]
            and right["independent_publication_history_checkpoint_valid"]):
        return _deny("unverified-competing-publication-checkpoint-evidence")
    if (left["initial_previous_publication_sha256"] !=
            right["initial_previous_publication_sha256"]
            or left["genesis_witness_roster_sha256"] !=
            right["genesis_witness_roster_sha256"]
            or left["genesis_policy_sha256"] != right["genesis_policy_sha256"]):
        return _deny("unrelated-cross-archive-publication-genesis")
    if (left["terminal_publication_sha256"] ==
            right["terminal_publication_sha256"]):
        return _deny("identical-terminal-publication-no-split")
    fork = history.inspect_historical_egress_publication_chain_split_view(
        left_inputs["history_inputs"], right_inputs["history_inputs"])
    if fork["egress_publication_history_fork_detected"]:
        return _deny("independently-witnessed-cross-archive-policy-fork", True)
    if fork["reason"] == "competing-valid-witness-roster-succession-pending-review":
        return _deny("independently-witnessed-competing-roster-successions",
                     witness_conflict=True)
    return _deny("distinct-archive-publication-evidence-no-proven-policy-fork")
