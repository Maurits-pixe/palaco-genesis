#!/usr/bin/env python3
"""PALACO v5.2 — separately signed custody and freshness of v5.1 checkpoints.

Offline/read-only verification of two independently authenticated archive
custody claims for an exact, reverified historical publication checkpoint.
The externally pinned challenge nonce and evaluation clock bind the claims.
Conflict reports are deterministic forensic digests, NOT stored incidents
or evidence of real-world custody/UTC/global completeness. GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_egress_publication_checkpoint_v51",
    Path(__file__).with_name("rfc3161_egress_publication_cross_archive_checkpoints.py"))
checkpoint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checkpoint)
registry = checkpoint.registry

DOMAIN = b"PALACO-CROSS-ARCHIVE-PUBLICATION-CUSTODY-V5.2\x00"
INCIDENT_DOMAIN = b"PALACO-CROSS-ARCHIVE-PUBLICATION-INCIDENT-V5.2\x00"
MAX_CLAIM_BYTES = 4096
MAX_CLAIMS = 8
MAX_AGE_SECONDS = 3600
CLAIM_KEYS = frozenset({
    "schema_version", "archive_id", "checkpoint_sha256",
    "terminal_publication_sha256", "terminal_witness_roster_sha256",
    "terminal_policy_sha256", "publication_count",
    "challenge_nonce_sha256", "claimed_observed_at_unix"})
ENTRY_KEYS = frozenset({"raw_claim", "signature_hex"})
ARGS = frozenset({
    "checkpoint_inputs", "archive_claims", "trusted_archive_keys",
    "archive_organizations", "revoked_archives",
    "expected_archive_roster_sha256", "challenge_nonce_sha256",
    "externally_authenticated_now_unix"})


def _deny(reason, policy_fork=False, witness_conflict=False):
    return {"publication_custody_freshness_valid": False,
            "cross_archive_policy_split_view_detected": policy_fork,
            "cross_archive_witness_conflict_detected": witness_conflict,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _roster_statement(keys, organizations, revoked):
    return {
        "schema_version": "5.2.0",
        "archive_keys": keys,
        "archive_organizations": organizations,
        "revoked_archives": sorted(revoked)}


def _claim(verified, archive_id, nonce, observed):
    return {
        "schema_version": "5.2.0", "archive_id": archive_id,
        "checkpoint_sha256": verified["checkpoint_sha256"],
        "terminal_publication_sha256": verified["terminal_publication_sha256"],
        "terminal_witness_roster_sha256": verified["terminal_witness_roster_sha256"],
        "terminal_policy_sha256": verified["terminal_policy_sha256"],
        "publication_count": verified["publication_count"],
        "challenge_nonce_sha256": nonce,
        "claimed_observed_at_unix": observed}


def verify_independent_cross_archive_publication_custody(
        checkpoint_inputs, archive_claims, trusted_archive_keys,
        archive_organizations, revoked_archives,
        expected_archive_roster_sha256, challenge_nonce_sha256,
        externally_authenticated_now_unix):
    """Signed claims relative to independently authenticated archive roster/clock."""
    if (type(checkpoint_inputs) is not dict or set(checkpoint_inputs) != checkpoint.ARGS
            or type(archive_claims) is not dict
            or not 2 <= len(archive_claims) <= MAX_CLAIMS
            or type(trusted_archive_keys) is not dict
            or type(archive_organizations) is not dict
            or type(revoked_archives) not in (set, frozenset)
            or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                   for x in (expected_archive_roster_sha256, challenge_nonce_sha256))
            or type(externally_authenticated_now_unix) is not int
            or not 1 <= externally_authenticated_now_unix <= 253402300799):
        return _deny("invalid-or-unanchored-cross-archive-custody-policy")
    try:
        if (set(trusted_archive_keys) != set(archive_organizations)
                or set(archive_claims) != set(trusted_archive_keys)
                or any(type(aid) is not str or not registry.ID.fullmatch(aid)
                       for aid in trusted_archive_keys)
                or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                       for x in trusted_archive_keys.values())
                or any(type(x) is not str or not registry.ID.fullmatch(x)
                       for x in archive_organizations.values())
                or any(type(x) is not str or not registry.ID.fullmatch(x)
                       for x in revoked_archives)):
            return _deny("inconsistent-cross-archive-custody-roster")
        roster = registry._canonical(_roster_statement(
            trusted_archive_keys, archive_organizations, revoked_archives))
        if hashlib.sha256(DOMAIN + roster).hexdigest() != expected_archive_roster_sha256:
            return _deny("independent-cross-archive-custody-roster-pin-mismatch")
        verified = checkpoint.verify_independent_publication_history_checkpoint(
            **checkpoint_inputs)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-checkpoint-or-custody-roster")
    if not verified["independent_publication_history_checkpoint_valid"]:
        return _deny("invalid-underlying-publication-checkpoint-" + verified["reason"])

    prohibited_keys = set(checkpoint_inputs["witness_public_keys"].values())
    prohibited_orgs = set(checkpoint_inputs["witness_organizations"].values())
    # Custodians must also be separate from publishers and roster witnesses.
    for package in checkpoint_inputs["history_inputs"]["publications"]:
        prohibited_keys.update(package["publication_keys"].values())
        prohibited_orgs.update(package["publication_organizations"].values())
        for field in ("raw_historical_roster", "raw_proposed_roster"):
            witness_roster = checkpoint.history.publication._decode_roster(package[field])
            prohibited_keys.update(v["public_key_hex"]
                                   for v in witness_roster["members"].values())
            prohibited_orgs.update(v["organization_id"]
                                   for v in witness_roster["members"].values())

    seen_keys, seen_orgs, receipts = set(), set(), []
    for aid, entry in sorted(archive_claims.items()):
        if aid in revoked_archives:
            return _deny("revoked-cross-archive-custodian")
        if type(entry) is not dict or set(entry) != ENTRY_KEYS:
            return _deny("invalid-custody-claim-entry")
        raw, sig = entry["raw_claim"], entry["signature_hex"]
        if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_CLAIM_BYTES
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
            return _deny("invalid-custody-claim-encoding")
        try:
            claim = json.loads(raw.decode("utf-8"))
            if (type(claim) is not dict or set(claim) != CLAIM_KEYS
                    or registry._canonical(claim) != raw):
                return _deny("noncanonical-cross-archive-custody-claim")
        except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
            return _deny("malformed-cross-archive-custody-claim")
        observed = claim["claimed_observed_at_unix"]
        if (type(observed) is not int
                or not externally_authenticated_now_unix - MAX_AGE_SECONDS
                <= observed <= externally_authenticated_now_unix
                or registry._canonical(claim) != registry._canonical(
                    _claim(verified, aid, challenge_nonce_sha256, observed))):
            return _deny("stale-replayed-or-substituted-custody-claim")
        key, org = trusted_archive_keys[aid], archive_organizations[aid]
        if (key in seen_keys or key in prohibited_keys or org in seen_orgs
                or org in prohibited_orgs):
            return _deny("nonindependent-cross-archive-custodians")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + raw)
        except (InvalidSignature, ValueError):
            return _deny("forged-cross-archive-custody-signature")
        seen_keys.add(key)
        seen_orgs.add(org)
        receipts.append({
            "archive_id": aid,
            "claim_sha256": hashlib.sha256(DOMAIN + raw).hexdigest(),
            "claimed_observed_at_unix": observed})
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-archive-organizations")
    return {"publication_custody_freshness_valid": True,
            "cross_archive_policy_split_view_detected": False,
            "cross_archive_witness_conflict_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "signed-archive-claims-over-submitted-checkpoint-no-real-custody-or-utc-proof",
            "checkpoint_sha256": verified["checkpoint_sha256"],
            "genesis_policy_sha256": verified["genesis_policy_sha256"],
            "genesis_witness_roster_sha256": verified["genesis_witness_roster_sha256"],
            "initial_previous_publication_sha256":
                verified["initial_previous_publication_sha256"],
            "terminal_publication_sha256": verified["terminal_publication_sha256"],
            "terminal_policy_sha256": verified["terminal_policy_sha256"],
            "terminal_witness_roster_sha256":
                verified["terminal_witness_roster_sha256"],
            "terminal_witness_revision": verified["terminal_witness_revision"],
            "publication_count": verified["publication_count"],
            "archive_count": len(receipts),
            "archive_roster_sha256": expected_archive_roster_sha256,
            "challenge_nonce_sha256": challenge_nonce_sha256,
            "verified_claims": receipts}


def inspect_cross_archive_custody_conflict(left_inputs, right_inputs):
    """Return a deterministic *report digest*, not a persisted incident record."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-custody-evidence")
    left = verify_independent_cross_archive_publication_custody(**left_inputs)
    right = verify_independent_cross_archive_publication_custody(**right_inputs)
    if not (left["publication_custody_freshness_valid"]
            and right["publication_custody_freshness_valid"]):
        return _deny("unverified-competing-custody-evidence")
    if (left["initial_previous_publication_sha256"] !=
            right["initial_previous_publication_sha256"]
            or left["genesis_policy_sha256"] != right["genesis_policy_sha256"]
            or left["genesis_witness_roster_sha256"] !=
            right["genesis_witness_roster_sha256"]):
        return _deny("unrelated-custody-publication-genesis")
    if left["terminal_publication_sha256"] == right["terminal_publication_sha256"]:
        return _deny("identical-custodied-publication-no-conflict")
    verdict = checkpoint.inspect_cross_archive_publication_checkpoint_consistency(
        left_inputs["checkpoint_inputs"], right_inputs["checkpoint_inputs"])
    if (not verdict["cross_archive_policy_split_view_detected"]
            and not verdict["cross_archive_witness_conflict_detected"]):
        return _deny("different-valid-custody-claims-no-proven-historical-fork")
    incident = {
        "schema_version": "5.2.0",
        "genesis_policy_sha256": left["genesis_policy_sha256"],
        "left_checkpoint_sha256": left["checkpoint_sha256"],
        "right_checkpoint_sha256": right["checkpoint_sha256"],
        "left_terminal_publication_sha256": left["terminal_publication_sha256"],
        "right_terminal_publication_sha256": right["terminal_publication_sha256"],
        "policy_fork": verdict["cross_archive_policy_split_view_detected"],
        "witness_conflict": verdict["cross_archive_witness_conflict_detected"]}
    return {**_deny("independently-custodied-historical-publication-conflict",
                    verdict["cross_archive_policy_split_view_detected"],
                    verdict["cross_archive_witness_conflict_detected"]),
            "incident_report_sha256": hashlib.sha256(
                INCIDENT_DOMAIN + registry._canonical(incident)).hexdigest(),
            "incident_report": incident,
            "incident_persisted": False}
