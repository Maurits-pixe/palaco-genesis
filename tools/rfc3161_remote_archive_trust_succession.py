#!/usr/bin/env python3
"""PALACO v4.6 — independently anchored egress trust-roster succession.

The prior and proposed v4.5 archive trust policies are reverified with
the same independently trusted dual-governor roster. A separately
pinned one-step transition binds both policy hashes/revisions and
requires two governor signatures. Archive identity/organization/URL
are stable; SPKI and public IP changes require the transition.
A rotated archive signing key requires old-and-new Ed25519 possession
proof. Revocations are monotonic. Always DRAFT/HOLD/DENY.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_archive_egress_v45",
    Path(__file__).with_name("rfc3161_remote_archive_egress_assurance.py"))
egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(egress)
registry = egress.registry
DOMAIN = b"PALACO-ARCHIVE-EGRESS-ROSTER-TRANSITION-V4.6\x00"
ROTATION_DOMAIN = b"PALACO-ARCHIVE-KEY-ROTATION-PROOF-V4.6\x00"
MAX_STATEMENT_BYTES = 4096
MAX_ROTATIONS = 8
STATEMENT_FIELDS = frozenset({
    "schema_version", "historical_policy_revision", "proposed_policy_revision",
    "historical_policy_sha256", "proposed_policy_sha256",
    "previous_transition_sha256"})
ARGS = frozenset({
    "historical_trust_inputs", "proposed_trust_inputs",
    "raw_transition", "expected_transition_sha256",
    "previous_transition_sha256", "historical_revision",
    "expected_latest_revision", "expected_latest_policy_sha256",
    "transition_signatures", "archive_rotation_proofs"})


def _deny(reason, conflicting=False):
    return {"archive_egress_succession_valid": False,
            "archive_egress_roster_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _statement(old, new, revision, previous):
    return {
        "schema_version": "4.6.0",
        "historical_policy_revision": revision,
        "proposed_policy_revision": revision + 1,
        "historical_policy_sha256": old,
        "proposed_policy_sha256": new,
        "previous_transition_sha256": previous}


def verify_archive_egress_trust_succession(
        historical_trust_inputs, proposed_trust_inputs,
        raw_transition, expected_transition_sha256,
        previous_transition_sha256, historical_revision,
        expected_latest_revision, expected_latest_policy_sha256,
        transition_signatures, archive_rotation_proofs):
    if (type(historical_trust_inputs) is not dict
            or set(historical_trust_inputs) != egress.TRUST_FIELDS
            or type(proposed_trust_inputs) is not dict
            or set(proposed_trust_inputs) != egress.TRUST_FIELDS
            or type(raw_transition) is not bytes
            or not 1 <= len(raw_transition) <= MAX_STATEMENT_BYTES
            or any(type(v) is not str or not registry.HEX64.fullmatch(v)
                   for v in (expected_transition_sha256, previous_transition_sha256,
                             expected_latest_policy_sha256))
            or type(historical_revision) is not int
            or type(expected_latest_revision) is not int
            or not 0 <= historical_revision < 1000000
            or expected_latest_revision != historical_revision + 1
            or type(transition_signatures) is not list
            or not 2 <= len(transition_signatures) <= egress.MAX_GOVERNORS
            or type(archive_rotation_proofs) is not list
            or len(archive_rotation_proofs) > MAX_ROTATIONS):
        return _deny("invalid-archive-succession-policy")
    old = egress.verify_governed_remote_archive_trust(**historical_trust_inputs)
    new = egress.verify_governed_remote_archive_trust(**proposed_trust_inputs)
    if not old.get("archive_trust_policy_valid"):
        return _deny("historical-egress-trust-" + old["reason"])
    if not new.get("archive_trust_policy_valid"):
        return _deny("proposed-egress-trust-" + new["reason"])
    if (historical_trust_inputs["governance_keys"] !=
            proposed_trust_inputs["governance_keys"]
            or historical_trust_inputs["governance_organizations"] !=
            proposed_trust_inputs["governance_organizations"]
            or historical_trust_inputs["revoked_governors"] !=
            proposed_trust_inputs["revoked_governors"]):
        return _deny("unapproved-egress-governance-roster-change")
    if new["policy_sha256"] != expected_latest_policy_sha256:
        return _deny("independently-pinned-latest-egress-policy-mismatch")
    earlier, later = old["policy"], new["policy"]
    for field in ("archive_endpoints", "archive_organizations"):
        if earlier[field] != later[field]:
            return _deny("unapproved-archive-identity-or-endpoint-reassignment")
    if not set(earlier["revoked_archives"]).issubset(later["revoked_archives"]):
        return _deny("archive-revocation-rollback")
    if old["policy_sha256"] == new["policy_sha256"]:
        return _deny("no-op-archive-trust-transition")
    try:
        submitted = json.loads(raw_transition.decode("utf-8"))
        if (type(submitted) is not dict or set(submitted) != STATEMENT_FIELDS
                or registry._canonical(submitted) != raw_transition):
            return _deny("noncanonical-egress-transition")
    except (ValueError, UnicodeError, RecursionError, TypeError, OverflowError):
        return _deny("malformed-egress-transition")
    canonical = registry._canonical(_statement(
        old["policy_sha256"], new["policy_sha256"],
        historical_revision, previous_transition_sha256))
    if raw_transition != canonical:
        return _deny("egress-transition-revision-or-policy-binding-mismatch")
    digest = hashlib.sha256(DOMAIN + canonical).hexdigest()
    if digest != expected_transition_sha256:
        return _deny("independent-egress-transition-pin-mismatch")
    governors = historical_trust_inputs["governance_keys"]
    organizations = historical_trust_inputs["governance_organizations"]
    revoked = historical_trust_inputs["revoked_governors"]
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in transition_signatures:
        if type(entry) is not dict or set(entry) != {"governor_id", "signature_hex"}:
            return _deny("malformed-transition-governor")
        gid, sig = entry["governor_id"], entry["signature_hex"]
        if (type(gid) is not str or not registry.ID.fullmatch(gid)
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)
                or gid in seen_ids or gid in revoked):
            return _deny("duplicate-or-revoked-transition-governor")
        key, org = governors.get(gid), organizations.get(gid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or key in seen_keys or org in seen_orgs):
            return _deny("nonindependent-transition-governor")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + canonical)
        except (InvalidSignature, ValueError):
            return _deny("invalid-egress-transition-governor-signature")
        seen_ids.add(gid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-transition-governance-quorum")
    rotations = {aid for aid in earlier["archive_signing_keys"]
                 if earlier["archive_signing_keys"][aid] !=
                 later["archive_signing_keys"][aid]}
    if len(rotations) != len(archive_rotation_proofs):
        return _deny("missing-or-surplus-archive-key-rotation-proof")
    seen_rotations = set()
    for entry in archive_rotation_proofs:
        if type(entry) is not dict or set(entry) != {
                "archive_id", "old_signature_hex", "new_signature_hex"}:
            return _deny("malformed-archive-key-rotation-proof")
        aid = entry["archive_id"]
        oldsig, newsig = entry["old_signature_hex"], entry["new_signature_hex"]
        if (type(aid) is not str or aid not in rotations or aid in seen_rotations
                or type(oldsig) is not str or not registry.HEX128.fullmatch(oldsig)
                or type(newsig) is not str or not registry.HEX128.fullmatch(newsig)):
            return _deny("duplicate-or-unapproved-archive-key-rotation")
        if aid in earlier["revoked_archives"]:
            return _deny("historically-revoked-archive-key-cannot-rotate")
        statement = ROTATION_DOMAIN + canonical + aid.encode("ascii")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(
                earlier["archive_signing_keys"][aid])).verify(
                    bytes.fromhex(oldsig), statement)
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(
                later["archive_signing_keys"][aid])).verify(
                    bytes.fromhex(newsig), statement)
        except (InvalidSignature, ValueError):
            return _deny("invalid-dual-archive-key-rotation-signature")
        seen_rotations.add(aid)
    return {"archive_egress_succession_valid": True,
            "archive_egress_roster_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "governed-egress-roster-transition-verified-not-promoted",
            "historical_policy_sha256": old["policy_sha256"],
            "proposed_policy_sha256": new["policy_sha256"],
            "historical_policy_revision": historical_revision,
            "proposed_policy_revision": expected_latest_revision,
            "previous_transition_sha256": previous_transition_sha256,
            "transition_sha256": digest,
            "archive_key_rotations": len(rotations)}


def inspect_archive_egress_roster_fork(left_inputs, right_inputs):
    """Two genuine independently signed competing successors of same head."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-egress-succession-evidence")
    left = verify_archive_egress_trust_succession(**left_inputs)
    right = verify_archive_egress_trust_succession(**right_inputs)
    if not left["archive_egress_succession_valid"] or not right["archive_egress_succession_valid"]:
        return _deny("unverified-competing-egress-succession")
    if (left["historical_policy_sha256"] != right["historical_policy_sha256"]
            or left["historical_policy_revision"] != right["historical_policy_revision"]
            or left["previous_transition_sha256"] != right["previous_transition_sha256"]):
        return _deny("distinct-egress-succession-predecessors")
    if left["proposed_policy_sha256"] == right["proposed_policy_sha256"]:
        return _deny("same-successor-policy-no-fork")
    return _deny("independently-signed-competing-egress-roster-successors", True)
