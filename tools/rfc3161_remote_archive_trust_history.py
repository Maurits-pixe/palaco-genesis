#!/usr/bin/env python3
"""PALACO v4.7 — consecutive governed archive egress trust histories.

Reverify every v4.6 old/new policy, governor quorum, key-rotation
proof and transition hash. Require externally pinned first predecessor,
genesis policy and terminal transition/policy/revision; reject missing
links, revocation rollback, retired-key resurrection, and split views.
Always GO-13 DRAFT/HOLD/DENY. No mutation or network promotion.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_archive_egress_succession_v46",
    Path(__file__).with_name("rfc3161_remote_archive_trust_succession.py"))
succession = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(succession)
registry = succession.registry

MAX_TRANSITIONS = 32
CHAIN_KEYS = frozenset({
    "transitions", "expected_initial_previous_transition_sha256",
    "expected_genesis_policy_sha256", "expected_terminal_transition_sha256",
    "expected_terminal_policy_sha256", "expected_terminal_revision"})


def _deny(reason, conflicting=False):
    return {"archive_egress_history_valid": False,
            "archive_egress_history_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _verify(inputs):
    if (type(inputs) is not dict or set(inputs) != CHAIN_KEYS
            or type(inputs["transitions"]) is not list
            or not 2 <= len(inputs["transitions"]) <= MAX_TRANSITIONS
            or any(type(inputs[k]) is not str
                   or not registry.HEX64.fullmatch(inputs[k])
                   for k in ("expected_initial_previous_transition_sha256",
                             "expected_genesis_policy_sha256",
                             "expected_terminal_transition_sha256",
                             "expected_terminal_policy_sha256"))
            or type(inputs["expected_terminal_revision"]) is not int
            or not 1 <= inputs["expected_terminal_revision"] <= 1000000):
        return _deny("invalid-or-unanchored-egress-history")
    previous_hash = inputs["expected_initial_previous_transition_sha256"]
    expected_policy = inputs["expected_genesis_policy_sha256"]
    previous_revision = None
    governance_keys = None
    governance_orgs = None
    retired_keys = set()
    observed_keys = {}
    history = []
    for index, item in enumerate(inputs["transitions"]):
        if type(item) is not dict or set(item) != succession.ARGS:
            return _deny("malformed-egress-history-transition-" + str(index))
        if item["previous_transition_sha256"] != previous_hash:
            return _deny("egress-transition-hash-link-broken-" + str(index))
        if index == 0:
            if (item["historical_trust_inputs"]["expected_trust_policy_sha256"]
                    != expected_policy):
                return _deny("independent-egress-genesis-policy-mismatch")
        else:
            if (item["historical_trust_inputs"]["expected_trust_policy_sha256"]
                    != expected_policy):
                return _deny("egress-policy-successor-link-broken-" + str(index))
            if item["historical_revision"] != previous_revision:
                return _deny("egress-policy-revision-gap-or-rollback-" + str(index))
        verified = succession.verify_archive_egress_trust_succession(**item)
        if not verified["archive_egress_succession_valid"]:
            return _deny("invalid-governed-egress-transition-" + str(index)
                         + "-" + verified["reason"])
        old = succession.egress.verify_governed_remote_archive_trust(
            **item["historical_trust_inputs"])["policy"]
        new = succession.egress.verify_governed_remote_archive_trust(
            **item["proposed_trust_inputs"])["policy"]
        gov_keys = item["historical_trust_inputs"]["governance_keys"]
        gov_orgs = item["historical_trust_inputs"]["governance_organizations"]
        if index == 0:
            governance_keys, governance_orgs = gov_keys, gov_orgs
        elif gov_keys != governance_keys or gov_orgs != governance_orgs:
            return _deny("historical-egress-governor-reassignment-" + str(index))
        for aid, key in old["archive_signing_keys"].items():
            if key in retired_keys:
                return _deny("retired-archive-key-reintroduced-" + str(index))
            if key in observed_keys and observed_keys[key] != aid:
                return _deny("archive-key-reassigned-between-identities-" + str(index))
            observed_keys[key] = aid
        for aid, key in new["archive_signing_keys"].items():
            if key in retired_keys:
                return _deny("retired-archive-key-resurrected-" + str(index))
            if key in observed_keys and observed_keys[key] != aid:
                return _deny("archive-key-reassigned-between-identities-" + str(index))
            observed_keys[key] = aid
        if len(set(new["archive_signing_keys"].values())) != len(new["archive_signing_keys"]):
            return _deny("nonindependent-archive-public-keys-" + str(index))
        if len(set(new["archive_organizations"].values())) != len(new["archive_organizations"]):
            return _deny("nonindependent-archive-organizations-" + str(index))
        for aid, old_key in old["archive_signing_keys"].items():
            if new["archive_signing_keys"][aid] != old_key:
                retired_keys.add(old_key)
        previous_hash = verified["transition_sha256"]
        expected_policy = verified["proposed_policy_sha256"]
        previous_revision = verified["proposed_policy_revision"]
        history.append({
            "historical_policy_revision": verified["historical_policy_revision"],
            "proposed_policy_revision": previous_revision,
            "historical_policy_sha256": verified["historical_policy_sha256"],
            "proposed_policy_sha256": expected_policy,
            "transition_sha256": previous_hash})
    if (previous_hash != inputs["expected_terminal_transition_sha256"]
            or expected_policy != inputs["expected_terminal_policy_sha256"]
            or previous_revision != inputs["expected_terminal_revision"]):
        return _deny("independent-terminal-egress-history-anchor-mismatch")
    return {"archive_egress_history_valid": True,
            "archive_egress_history_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "governed-historical-egress-chain-verified-not-promoted",
            "transition_count": len(history),
            "initial_previous_transition_sha256":
                inputs["expected_initial_previous_transition_sha256"],
            "genesis_policy_sha256": inputs["expected_genesis_policy_sha256"],
            "terminal_transition_sha256": previous_hash,
            "terminal_policy_sha256": expected_policy,
            "terminal_revision": previous_revision,
            "verified_history": history}


def verify_historical_archive_egress_roster_chain(
        transitions, expected_initial_previous_transition_sha256,
        expected_genesis_policy_sha256, expected_terminal_transition_sha256,
        expected_terminal_policy_sha256, expected_terminal_revision):
    """Review supplied complete bounded chain, not worldwide completeness."""
    return _verify(locals())


def inspect_historical_archive_egress_chain_fork(left_inputs, right_inputs):
    """Quarantine valid same-predecessor divergent policies, not prefix extension."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != CHAIN_KEYS or set(right_inputs) != CHAIN_KEYS):
        return _deny("invalid-competing-historical-egress-chains")
    left = _verify(left_inputs)
    right = _verify(right_inputs)
    if not (left["archive_egress_history_valid"]
            and right["archive_egress_history_valid"]):
        return _deny("unverified-competing-historical-egress-chains")
    if (left["genesis_policy_sha256"] != right["genesis_policy_sha256"]
            or left["initial_previous_transition_sha256"] !=
            right["initial_previous_transition_sha256"]):
        return _deny("different-egress-chain-genesis")
    for a, b in zip(left["verified_history"], right["verified_history"]):
        if (a["historical_policy_revision"] != b["historical_policy_revision"]
                or a["historical_policy_sha256"] != b["historical_policy_sha256"]):
            return _deny("unrelated-egress-chain-predecessors")
        if a["proposed_policy_sha256"] != b["proposed_policy_sha256"]:
            return _deny("independently-governed-egress-policy-history-fork",
                         conflicting=True)
        if a["transition_sha256"] != b["transition_sha256"]:
            return _deny("distinct-transition-evidence-same-policy-history")
    return _deny("same-egress-history-or-legitimate-prefix-extension")
