#!/usr/bin/env python3
"""PALACO v4.0 — full consecutive, independently witnessed roster checkpoint chain.

Every transition is re-verified by v3.9, with exact historic/successor
registry continuity, consecutive revisions, linked checkpoint SHA-256,
and externally pinned beginning and terminal evidence. Fork inspection
compares independently verified common-prefix successors. Review only.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_time_roster_checkpoint_v39",
    Path(__file__).with_name("rfc3161_historical_time_roster_checkpoints.py"))
checkpoint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checkpoint)
registry = checkpoint.registry

MAX_CHECKPOINTS = 32
CHAIN_KEYS = frozenset({
    "checkpoints", "expected_initial_previous_checkpoint_sha256",
    "expected_genesis_roster_sha256", "expected_terminal_checkpoint_sha256"})


def _deny(reason, conflicting=False):
    return {"time_roster_checkpoint_chain_valid": False,
            "historical_chain_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _verify(checkpoints, initial_pin, genesis_pin, tip_pin):
    if (type(checkpoints) is not list
            or not 2 <= len(checkpoints) <= MAX_CHECKPOINTS
            or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                   for x in (initial_pin, genesis_pin, tip_pin))):
        return _deny("invalid-or-unanchored-historical-checkpoint-chain")
    previous_checkpoint, previous_roster, previous_revision = (
        initial_pin, genesis_pin, None)
    root_governance_keys, root_governance_orgs = None, None
    root_archive_keys, root_archive_orgs = None, None
    revoked_archive = set()
    history = []
    for index, package in enumerate(checkpoints):
        if type(package) is not dict or set(package) != checkpoint.EVIDENCE_KEYS:
            return _deny("malformed-checkpoint-chain-entry-" + str(index))
        inputs = package["roster_inputs"]
        if type(inputs) is not dict or set(inputs) != checkpoint.ROSTER_KEYS:
            return _deny("malformed-checkpoint-roster-entry-" + str(index))
        if package["previous_checkpoint_sha256"] != previous_checkpoint:
            return _deny("checkpoint-hash-link-broken-" + str(index))
        if inputs["expected_historical_registry_sha256"] != previous_roster:
            return _deny("historical-register-link-broken-" + str(index))
        try:
            old_raw = registry._decode(inputs["historical_registry_raw"])
            new_raw = registry._decode(inputs["successor_registry_raw"])
        except (ValueError, KeyError, TypeError) as exc:
            return _deny("malformed-checkpoint-chain-register-" + str(index) +
                         "-" + str(exc))
        if (previous_revision is not None
                and old_raw["revision"] != previous_revision):
            return _deny("missing-or-rollback-roster-revision-" + str(index))
        if index:
            previous_package = checkpoints[index - 1]
            if old_raw != registry._decode(
                    previous_package["roster_inputs"]["successor_registry_raw"]):
                return _deny("previous-roster-history-rewritten-" + str(index))
        governance_keys = inputs["governance_keys"]
        governance_orgs = inputs["governance_organizations"]
        archive_keys = package["checkpoint_witness_keys"]
        archive_orgs = package["checkpoint_witness_organizations"]
        if index == 0:
            root_governance_keys, root_governance_orgs = governance_keys, governance_orgs
            root_archive_keys, root_archive_orgs = archive_keys, archive_orgs
        elif (governance_keys != root_governance_keys
              or governance_orgs != root_governance_orgs
              or archive_keys != root_archive_keys
              or archive_orgs != root_archive_orgs):
            return _deny("unapproved-chain-signer-trust-rollover-" + str(index))
        archive_revoked_now = package["revoked_checkpoint_witnesses"]
        if (type(archive_revoked_now) not in (set, frozenset)
                or not revoked_archive.issubset(archive_revoked_now)):
            return _deny("checkpoint-witness-revocation-rollback-" + str(index))
        result = checkpoint.verify_historical_time_roster_checkpoint(**package)
        if not result["historical_time_roster_checkpoint_valid"]:
            return _deny("invalid-checkpoint-" + str(index) + "-" + result["reason"])
        previous_checkpoint = result["checkpoint_sha256"]
        previous_roster = result["successor_roster_sha256"]
        previous_revision = result["successor_roster_revision"]
        revoked_archive = set(archive_revoked_now)
        history.append({
            "checkpoint_sha256": previous_checkpoint,
            "historical_roster_sha256": result["historical_roster_sha256"],
            "successor_roster_sha256": previous_roster,
            "historical_roster_revision": result["historical_roster_revision"],
            "successor_roster_revision": previous_revision
        })
    if previous_checkpoint != tip_pin:
        return _deny("independent-terminal-checkpoint-pin-mismatch")
    return {"time_roster_checkpoint_chain_valid": True,
            "historical_chain_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "submitted-checkpoint-chain-verified-not-global-completeness",
            "checkpoint_count": len(history),
            "initial_previous_checkpoint_sha256": initial_pin,
            "genesis_roster_sha256": genesis_pin,
            "terminal_checkpoint_sha256": tip_pin,
            "terminal_roster_sha256": previous_roster,
            "terminal_roster_revision": previous_revision,
            "verified_history": history}


def verify_historical_time_roster_checkpoint_chain(
        checkpoints, expected_initial_previous_checkpoint_sha256,
        expected_genesis_roster_sha256, expected_terminal_checkpoint_sha256):
    """Verify every supplied checkpoint against independently authenticated pins."""
    return _verify(checkpoints, expected_initial_previous_checkpoint_sha256,
                   expected_genesis_roster_sha256,
                   expected_terminal_checkpoint_sha256)


def inspect_historical_time_roster_chain_fork(left_inputs, right_inputs):
    """Find a genuine same-revision fork, not a lawful longer prefix extension."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != CHAIN_KEYS or set(right_inputs) != CHAIN_KEYS):
        return _deny("invalid-competing-checkpoint-chain-inputs")
    try:
        left = verify_historical_time_roster_checkpoint_chain(**left_inputs)
        right = verify_historical_time_roster_checkpoint_chain(**right_inputs)
    except (ValueError, KeyError, TypeError):
        return _deny("malformed-competing-checkpoint-chain-inputs")
    if not (left["time_roster_checkpoint_chain_valid"]
            and right["time_roster_checkpoint_chain_valid"]):
        return _deny("unverified-competing-checkpoint-chains")
    if (left["initial_previous_checkpoint_sha256"] !=
            right["initial_previous_checkpoint_sha256"]
            or left["genesis_roster_sha256"] != right["genesis_roster_sha256"]):
        return _deny("different-checkpoint-chain-genesis")
    for a, b in zip(left["verified_history"], right["verified_history"]):
        if a["historical_roster_revision"] != b["historical_roster_revision"]:
            return _deny("unrelated-checkpoint-revision-ranges")
        if a["historical_roster_sha256"] != b["historical_roster_sha256"]:
            return _deny("unrelated-checkpoint-chain-predecessors")
        if a["successor_roster_sha256"] != b["successor_roster_sha256"]:
            return _deny("competing-governed-roster-history-fork", conflicting=True)
    return _deny("same-history-or-legitimate-prefix-extension")
