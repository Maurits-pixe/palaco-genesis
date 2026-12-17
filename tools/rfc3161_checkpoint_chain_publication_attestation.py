#!/usr/bin/env python3
"""PALACO v4.1 — independently signed full checkpoint-chain publication attestation.

Replays v4.0, binds exact chain manifest to independently anchored hash,
and demands a quorum of separate Ed25519 publication archives. Detects
valid competing heads at the same terminal register revision.
No trusted-time or global completeness assertion; GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_historical_roster_chain_v40",
    Path(__file__).with_name("rfc3161_historical_time_roster_checkpoint_chain.py"))
chain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(chain)
registry = chain.registry
DOMAIN = b"PALACO-HISTORICAL-ROSTER-CHAIN-PUBLICATION-V4.1\x00"
MAX_MANIFEST_BYTES = 4096
MAX_ARCHIVES = 16
CHAIN_KEYS = chain.CHAIN_KEYS
ARGS = frozenset({
    "chain_inputs", "raw_publication_manifest", "expected_publication_manifest_sha256",
    "publication_signatures", "trusted_publication_keys",
    "publication_organizations", "revoked_publication_archives"})
MANIFEST_KEYS = frozenset({
    "schema_version", "initial_previous_checkpoint_sha256",
    "genesis_roster_sha256", "terminal_checkpoint_sha256",
    "terminal_roster_sha256", "terminal_roster_revision",
    "checkpoint_count", "checkpoint_digest_sequence_sha256"})


def _deny(reason, conflicting=False):
    return {"checkpoint_chain_publication_valid": False,
            "publication_split_view_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _manifest(verified):
    digests = [item["checkpoint_sha256"] for item in verified["verified_history"]]
    return {
        "schema_version": "4.1.0",
        "initial_previous_checkpoint_sha256":
            verified["initial_previous_checkpoint_sha256"],
        "genesis_roster_sha256": verified["genesis_roster_sha256"],
        "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
        "terminal_roster_sha256": verified["terminal_roster_sha256"],
        "terminal_roster_revision": verified["terminal_roster_revision"],
        "checkpoint_count": verified["checkpoint_count"],
        "checkpoint_digest_sequence_sha256": hashlib.sha256(
            b"PALACO-HISTORICAL-ROSTER-CHAIN-SEQUENCE-V4.1\x00"
            + registry._canonical(digests)).hexdigest()
    }


def verify_independent_checkpoint_chain_publication(
        chain_inputs, raw_publication_manifest, expected_publication_manifest_sha256,
        publication_signatures, trusted_publication_keys,
        publication_organizations, revoked_publication_archives):
    """Check independently pinned, witnessed publication of a complete submitted chain."""
    if (type(chain_inputs) is not dict or set(chain_inputs) != CHAIN_KEYS
            or type(raw_publication_manifest) is not bytes
            or not 1 <= len(raw_publication_manifest) <= MAX_MANIFEST_BYTES
            or type(expected_publication_manifest_sha256) is not str
            or not registry.HEX64.fullmatch(expected_publication_manifest_sha256)
            or type(publication_signatures) is not list
            or not 2 <= len(publication_signatures) <= MAX_ARCHIVES
            or type(trusted_publication_keys) is not dict
            or type(publication_organizations) is not dict
            or type(revoked_publication_archives) not in (set, frozenset)):
        return _deny("invalid-independent-checkpoint-publication-policy")
    try:
        submitted = json.loads(raw_publication_manifest.decode("utf-8"))
        if (type(submitted) is not dict or set(submitted) != MANIFEST_KEYS
                or registry._canonical(submitted) != raw_publication_manifest):
            return _deny("noncanonical-checkpoint-publication-manifest")
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-checkpoint-publication-manifest")
    digest = hashlib.sha256(DOMAIN + raw_publication_manifest).hexdigest()
    if digest != expected_publication_manifest_sha256:
        return _deny("independent-publication-manifest-pin-mismatch")
    verified = chain.verify_historical_time_roster_checkpoint_chain(**chain_inputs)
    if not verified["time_roster_checkpoint_chain_valid"]:
        return _deny("historical-checkpoint-chain-" + verified["reason"])
    if registry._canonical(submitted) != registry._canonical(_manifest(verified)):
        return _deny("checkpoint-publication-chain-mismatch")
    # Checkpoint publication witnesses must be independent of time,
    # governance and v3.9 checkpoint witnesses for every provided transition.
    prohibited_keys, prohibited_orgs = set(), set()
    for package in chain_inputs["checkpoints"]:
        roster_inputs = package["roster_inputs"]
        historic = registry._decode(roster_inputs["historical_registry_raw"])
        prohibited_keys.update(m["key_hex"] for m in historic["members"].values())
        prohibited_orgs.update(m["organization"] for m in historic["members"].values())
        for keys, orgs in (
            (roster_inputs["governance_keys"], roster_inputs["governance_organizations"]),
            (package["checkpoint_witness_keys"], package["checkpoint_witness_organizations"])):
            prohibited_keys.update(keys.values())
            prohibited_orgs.update(orgs.values())
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in publication_signatures:
        if type(entry) is not dict or set(entry) != {"archive_id", "signature_hex"}:
            return _deny("malformed-publication-archive-entry")
        wid, signature = entry["archive_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str or not registry.HEX128.fullmatch(signature)):
            return _deny("invalid-publication-archive-signature-encoding")
        if wid in seen_ids or wid in revoked_publication_archives:
            return _deny("duplicate-or-revoked-publication-archive")
        key = trusted_publication_keys.get(wid)
        org = publication_organizations.get(wid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-authenticated-publication-archive")
        if key in seen_keys or key in prohibited_keys or org in prohibited_orgs:
            return _deny("nonindependent-publication-archive")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + raw_publication_manifest)
        except (ValueError, InvalidSignature):
            return _deny("invalid-publication-archive-signature")
        seen_ids.add(wid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-publication-organizations")
    return {"checkpoint_chain_publication_valid": True,
            "publication_split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "two-independent-archives-attested-submitted-chain-not-global-completeness",
            "publication_manifest_sha256": digest,
            "checkpoint_count": verified["checkpoint_count"],
            "genesis_roster_sha256": verified["genesis_roster_sha256"],
            "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
            "terminal_roster_sha256": verified["terminal_roster_sha256"],
            "terminal_roster_revision": verified["terminal_roster_revision"],
            "initial_previous_checkpoint_sha256":
                verified["initial_previous_checkpoint_sha256"],
            "archive_count": len(seen_ids),
            "organization_count": len(seen_orgs)}


def inspect_independent_checkpoint_chain_publication_split_view(left_inputs, right_inputs):
    """Only detect independently witnessed same-revision competing roster heads."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-publication-evidence")
    try:
        left = verify_independent_checkpoint_chain_publication(**left_inputs)
        right = verify_independent_checkpoint_chain_publication(**right_inputs)
    except (ValueError, KeyError, TypeError):
        return _deny("malformed-competing-publication-evidence")
    if not (left["checkpoint_chain_publication_valid"]
            and right["checkpoint_chain_publication_valid"]):
        return _deny("unverified-competing-checkpoint-publications")
    if (left["genesis_roster_sha256"] != right["genesis_roster_sha256"]
            or left["initial_previous_checkpoint_sha256"] !=
            right["initial_previous_checkpoint_sha256"]):
        return _deny("unrelated-checkpoint-publication-genesis")
    if (left["terminal_roster_revision"] != right["terminal_roster_revision"]
            or left["checkpoint_count"] != right["checkpoint_count"]):
        return _deny("different-publication-revisions-not-a-split")
    if left["terminal_roster_sha256"] == right["terminal_roster_sha256"]:
        return _deny("same-terminal-roster-no-split")
    # Compare complete verified histories to ensure the actual fork is a
    # shared-predecessor conflict, not merely unrelated valid paths.
    fork = chain.inspect_historical_time_roster_chain_fork(
        left_inputs["chain_inputs"], right_inputs["chain_inputs"])
    if not fork["historical_chain_fork_detected"]:
        return _deny("unproven-historical-publication-fork")
    return _deny("two-independently-published-conflicting-roster-histories",
                 conflicting=True)
