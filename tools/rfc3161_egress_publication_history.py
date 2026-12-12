#!/usr/bin/env python3
"""PALACO v5.0 — independently pinned egress publication and witness history.

Replays every v4.9 signed checkpoint publication, verifies consecutive
publication hash links and old->new witness rosters, irreversible witness
revocations and append-only egress policy histories. Distinct signed
policy forks are quarantined. No time, global publication, or authority.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_egress_publication_v49",
    Path(__file__).with_name("rfc3161_egress_checkpoint_publication_succession.py"))
publication = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publication)
registry = publication.registry

MAX_PUBLICATIONS = 32
CHAIN_KEYS = frozenset({
    "publications", "expected_initial_previous_publication_sha256",
    "expected_genesis_witness_roster_sha256", "expected_genesis_policy_sha256",
    "expected_terminal_publication_sha256",
    "expected_terminal_witness_roster_sha256",
    "expected_terminal_witness_revision",
    "expected_terminal_policy_sha256"})


def _deny(reason, conflicting=False):
    return {"egress_publication_history_valid": False,
            "egress_publication_history_fork_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _verify(inputs):
    if (type(inputs) is not dict or set(inputs) != CHAIN_KEYS
            or type(inputs["publications"]) is not list
            or not 2 <= len(inputs["publications"]) <= MAX_PUBLICATIONS
            or any(type(inputs[k]) is not str
                   or not registry.HEX64.fullmatch(inputs[k])
                   for k in ("expected_initial_previous_publication_sha256",
                             "expected_genesis_witness_roster_sha256",
                             "expected_genesis_policy_sha256",
                             "expected_terminal_publication_sha256",
                             "expected_terminal_witness_roster_sha256",
                             "expected_terminal_policy_sha256"))
            or type(inputs["expected_terminal_witness_revision"]) is not int
            or not 1 <= inputs["expected_terminal_witness_revision"] <= 1000000):
        return _deny("invalid-or-unanchored-egress-publication-history")
    previous_publication = inputs["expected_initial_previous_publication_sha256"]
    expected_roster = inputs["expected_genesis_witness_roster_sha256"]
    expected_revision = None
    prior_checkpoint_history = None
    publisher_keys = None
    publisher_orgs = None
    revoked_publishers = set()
    seen_history = []
    for index, package in enumerate(inputs["publications"]):
        if type(package) is not dict or set(package) != publication.ARGS:
            return _deny("malformed-egress-publication-history-entry-" + str(index))
        if package["previous_publication_sha256"] != previous_publication:
            return _deny("missing-or-rollback-publication-hash-link-" + str(index))
        if package["expected_historical_roster_sha256"] != expected_roster:
            return _deny("historical-checkpoint-witness-roster-link-broken-" + str(index))
        if (expected_revision is not None
                and package["expected_latest_roster_revision"] != expected_revision + 1):
            return _deny("historical-witness-revision-gap-or-rollback-" + str(index))
        if index == 0:
            publisher_keys = package["publication_keys"]
            publisher_orgs = package["publication_organizations"]
        elif (package["publication_keys"] != publisher_keys
              or package["publication_organizations"] != publisher_orgs):
            return _deny("unapproved-publication-archive-signer-rollover-" + str(index))
        current_revocations = package["revoked_publication_archives"]
        if (type(current_revocations) not in (set, frozenset)
                or not revoked_publishers.issubset(current_revocations)):
            return _deny("publication-archive-revocation-rollback-" + str(index))
        try:
            checked = publication.verify_egress_checkpoint_publication_and_witness_succession(
                **package)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return _deny("malformed-historical-egress-publication-" + str(index))
        if not checked["egress_checkpoint_publication_valid"]:
            return _deny("invalid-historical-egress-publication-" + str(index)
                         + "-" + checked["reason"])
        if checked["genesis_policy_sha256"] != inputs["expected_genesis_policy_sha256"]:
            return _deny("independent-publication-genesis-policy-mismatch-" + str(index))
        try:
            inner = publication.checkpoint.history.verify_historical_archive_egress_roster_chain(
                **package["checkpoint_inputs"]["history_inputs"])
        except (ValueError, TypeError, KeyError):
            return _deny("malformed-historical-egress-checkpoint-chain-" + str(index))
        if not inner["archive_egress_history_valid"]:
            return _deny("invalid-historical-egress-checkpoint-chain-" + str(index))
        current_history = inner["verified_history"]
        if prior_checkpoint_history is not None:
            if (len(current_history) not in (
                    len(prior_checkpoint_history), len(prior_checkpoint_history) + 1)
                    or current_history[:len(prior_checkpoint_history)]
                    != prior_checkpoint_history):
                return _deny("published-egress-policy-history-rollback-or-fork-" +
                             str(index))
        prior_checkpoint_history = current_history
        previous_publication = checked["publication_sha256"]
        expected_roster = checked["proposed_roster_sha256"]
        expected_revision = checked["proposed_roster_revision"]
        revoked_publishers = set(current_revocations)
        seen_history.append({
            "publication_sha256": previous_publication,
            "historical_roster_sha256": checked["historical_roster_sha256"],
            "proposed_roster_sha256": expected_roster,
            "historical_roster_revision": checked["historical_roster_revision"],
            "proposed_roster_revision": expected_revision,
            "checkpoint_sha256": checked["checkpoint_sha256"],
            "terminal_policy_sha256": checked["terminal_policy_sha256"],
            "terminal_policy_revision": checked["terminal_revision"]})
    if (previous_publication != inputs["expected_terminal_publication_sha256"]
            or expected_roster != inputs["expected_terminal_witness_roster_sha256"]
            or expected_revision != inputs["expected_terminal_witness_revision"]
            or seen_history[-1]["terminal_policy_sha256"]
            != inputs["expected_terminal_policy_sha256"]):
        return _deny("independently-pinned-egress-publication-terminal-mismatch")
    return {"egress_publication_history_valid": True,
            "egress_publication_history_fork_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "submitted-witness-and-publication-history-verified-no-complete-custody",
            "publication_count": len(seen_history),
            "initial_previous_publication_sha256":
                inputs["expected_initial_previous_publication_sha256"],
            "genesis_witness_roster_sha256":
                inputs["expected_genesis_witness_roster_sha256"],
            "genesis_policy_sha256": inputs["expected_genesis_policy_sha256"],
            "terminal_publication_sha256": previous_publication,
            "terminal_witness_roster_sha256": expected_roster,
            "terminal_witness_revision": expected_revision,
            "terminal_policy_sha256": seen_history[-1]["terminal_policy_sha256"],
            "verified_publications": seen_history}


def verify_historical_egress_publication_and_witness_chain(
        publications, expected_initial_previous_publication_sha256,
        expected_genesis_witness_roster_sha256, expected_genesis_policy_sha256,
        expected_terminal_publication_sha256,
        expected_terminal_witness_roster_sha256,
        expected_terminal_witness_revision, expected_terminal_policy_sha256):
    return _verify(locals())


def inspect_historical_egress_publication_chain_split_view(left_inputs, right_inputs):
    """Only prove different governed egress policy histories with a shared origin."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != CHAIN_KEYS or set(right_inputs) != CHAIN_KEYS):
        return _deny("invalid-competing-egress-publication-chains")
    left = _verify(left_inputs)
    right = _verify(right_inputs)
    if not (left["egress_publication_history_valid"]
            and right["egress_publication_history_valid"]):
        return _deny("unverified-competing-egress-publication-chains")
    if (left["initial_previous_publication_sha256"] !=
            right["initial_previous_publication_sha256"]
            or left["genesis_witness_roster_sha256"] !=
            right["genesis_witness_roster_sha256"]
            or left["genesis_policy_sha256"] != right["genesis_policy_sha256"]):
        return _deny("unrelated-egress-publication-chain-origins")
    for idx, (a, b) in enumerate(zip(
            left["verified_publications"], right["verified_publications"])):
        if a["historical_roster_sha256"] != b["historical_roster_sha256"]:
            return _deny("different-witness-roster-predecessors")
        if a["terminal_policy_sha256"] != b["terminal_policy_sha256"]:
            fork = publication.checkpoint.history.inspect_historical_archive_egress_chain_fork(
                left_inputs["publications"][idx]["checkpoint_inputs"]["history_inputs"],
                right_inputs["publications"][idx]["checkpoint_inputs"]["history_inputs"])
            if fork["archive_egress_history_fork_detected"]:
                return _deny("independently-published-competing-egress-policy-histories",
                             conflicting=True)
            return _deny("different-published-policies-without-proven-shared-fork")
        if a["proposed_roster_sha256"] != b["proposed_roster_sha256"]:
            return _deny("competing-valid-witness-roster-succession-pending-review")
        if a["publication_sha256"] != b["publication_sha256"]:
            return _deny("different-publication-evidence-same-roster-and-policy")
    return _deny("same-egress-publication-history-or-valid-prefix-extension")
