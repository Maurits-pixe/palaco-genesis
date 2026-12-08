#!/usr/bin/env python3
"""PALACO v4.9 — witnessed checkpoint publication with historical witness succession.

Two independently pinned, canonical checkpoint-witness rosters form one
anti-rollback transition. A two-organization quorum from EACH roster
signs the exact successor transition. Two unrelated publication
organizations then sign a checkpoint publication manifest bound to
both rosters, the verified v4.8 checkpoint and a prior publication
digest. This is read-only review, not UTC or global completeness.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_egress_checkpoint_v48",
    Path(__file__).with_name("rfc3161_remote_archive_trust_checkpoints.py"))
checkpoint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checkpoint)
registry = checkpoint.registry

ROSTER_DOMAIN = b"PALACO-EGRESS-CHECKPOINT-WITNESS-ROSTER-V4.9\x00"
TRANSITION_DOMAIN = b"PALACO-EGRESS-CHECKPOINT-WITNESS-SUCCESSION-V4.9\x00"
PUBLICATION_DOMAIN = b"PALACO-EGRESS-CHECKPOINT-PUBLICATION-V4.9\x00"
MAX_ROSTER = 4096
MAX_PUBLICATION = 4096
MAX_WITNESSES = 16
ROSTER_FIELDS = frozenset({"schema_version", "revision", "previous_roster_sha256",
                           "members", "revoked_ids"})
MEMBER_FIELDS = frozenset({"public_key_hex", "organization_id"})
PUB_FIELDS = frozenset({"schema_version", "checkpoint_sha256",
                        "genesis_policy_sha256", "terminal_policy_sha256",
                        "terminal_revision", "previous_publication_sha256",
                        "historical_roster_sha256", "proposed_roster_sha256",
                        "historical_roster_revision", "proposed_roster_revision",
                        "roster_transition_sha256"})
ARGS = frozenset({"checkpoint_inputs", "raw_historical_roster",
                  "raw_proposed_roster", "expected_historical_roster_sha256",
                  "expected_proposed_roster_sha256",
                  "expected_latest_roster_revision",
                  "historical_transition_signatures",
                  "proposed_transition_signatures",
                  "previous_publication_sha256", "raw_publication_manifest",
                  "expected_publication_sha256", "publication_signatures",
                  "publication_keys", "publication_organizations",
                  "revoked_publication_archives"})


def _deny(reason, conflicting=False):
    return {"egress_checkpoint_publication_valid": False,
            "historical_publication_split_view_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _decode_roster(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_ROSTER:
        raise ValueError("invalid-roster-budget")
    obj = json.loads(raw.decode("utf-8"))
    if (type(obj) is not dict or set(obj) != ROSTER_FIELDS
            or registry._canonical(obj) != raw
            or obj["schema_version"] != "4.9.0"
            or type(obj["revision"]) is not int
            or not 0 <= obj["revision"] <= 1000000
            or type(obj["previous_roster_sha256"]) is not str
            or not registry.HEX64.fullmatch(obj["previous_roster_sha256"])
            or type(obj["members"]) is not dict
            or not 2 <= len(obj["members"]) <= MAX_WITNESSES
            or type(obj["revoked_ids"]) is not list
            or len(obj["revoked_ids"]) != len(set(obj["revoked_ids"]))):
        raise ValueError("noncanonical-or-invalid-witness-roster")
    keys = set()
    for wid, member in obj["members"].items():
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(member) is not dict or set(member) != MEMBER_FIELDS
                or type(member["public_key_hex"]) is not str
                or not registry.HEX64.fullmatch(member["public_key_hex"])
                or type(member["organization_id"]) is not str
                or not registry.ID.fullmatch(member["organization_id"])
                or member["public_key_hex"] in keys):
            raise ValueError("invalid-or-reused-roster-member")
        keys.add(member["public_key_hex"])
    if any(type(wid) is not str or wid not in obj["members"]
           for wid in obj["revoked_ids"]):
        raise ValueError("unknown-revoked-witness")
    return obj


def _quorum(entries, roster, message):
    if type(entries) is not list or not 2 <= len(entries) <= MAX_WITNESSES:
        return False
    ids, keys, orgs = set(), set(), set()
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return False
        wid, sig = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or wid in ids or wid in roster["revoked_ids"]
                or wid not in roster["members"]
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
            return False
        member = roster["members"][wid]
        key, org = member["public_key_hex"], member["organization_id"]
        if key in keys or org in orgs:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), message)
        except (InvalidSignature, ValueError):
            return False
        ids.add(wid)
        keys.add(key)
        orgs.add(org)
    return len(orgs) >= 2


def _transition_statement(old_hash, new_hash, old_revision, new_revision):
    return registry._canonical({
        "schema_version": "4.9.0", "historical_roster_sha256": old_hash,
        "proposed_roster_sha256": new_hash,
        "historical_roster_revision": old_revision,
        "proposed_roster_revision": new_revision})


def _publication_statement(verified, old_hash, new_hash, old_rev,
                           new_rev, previous, transition_hash):
    return {
        "schema_version": "4.9.0",
        "checkpoint_sha256": verified["checkpoint_sha256"],
        "genesis_policy_sha256": verified["genesis_policy_sha256"],
        "terminal_policy_sha256": verified["terminal_policy_sha256"],
        "terminal_revision": verified["terminal_revision"],
        "previous_publication_sha256": previous,
        "historical_roster_sha256": old_hash,
        "proposed_roster_sha256": new_hash,
        "historical_roster_revision": old_rev,
        "proposed_roster_revision": new_rev,
        "roster_transition_sha256": transition_hash}


def verify_egress_checkpoint_publication_and_witness_succession(
        checkpoint_inputs, raw_historical_roster, raw_proposed_roster,
        expected_historical_roster_sha256, expected_proposed_roster_sha256,
        expected_latest_roster_revision, historical_transition_signatures,
        proposed_transition_signatures, previous_publication_sha256,
        raw_publication_manifest, expected_publication_sha256,
        publication_signatures, publication_keys, publication_organizations,
        revoked_publication_archives):
    """The supplied independent roots must be externally authenticated."""
    if (type(checkpoint_inputs) is not dict or set(checkpoint_inputs) != checkpoint.ARGS
            or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                   for x in (expected_historical_roster_sha256,
                             expected_proposed_roster_sha256,
                             previous_publication_sha256,
                             expected_publication_sha256))
            or type(expected_latest_roster_revision) is not int
            or type(raw_publication_manifest) is not bytes
            or not 1 <= len(raw_publication_manifest) <= MAX_PUBLICATION
            or type(publication_signatures) is not list
            or not 2 <= len(publication_signatures) <= MAX_WITNESSES
            or type(publication_keys) is not dict
            or type(publication_organizations) is not dict
            or type(revoked_publication_archives) not in (set, frozenset)):
        return _deny("invalid-witness-publication-policy")
    try:
        old = _decode_roster(raw_historical_roster)
        new = _decode_roster(raw_proposed_roster)
    except (ValueError, KeyError, TypeError, UnicodeError,
            RecursionError, OverflowError):
        return _deny("invalid-canonical-witness-roster")
    old_hash = hashlib.sha256(ROSTER_DOMAIN + raw_historical_roster).hexdigest()
    new_hash = hashlib.sha256(ROSTER_DOMAIN + raw_proposed_roster).hexdigest()
    if (old_hash != expected_historical_roster_sha256
            or new_hash != expected_proposed_roster_sha256):
        return _deny("independent-witness-roster-pin-mismatch")
    if (new["previous_roster_sha256"] != old_hash
            or new["revision"] != old["revision"] + 1
            or new["revision"] != expected_latest_roster_revision):
        return _deny("witness-roster-rollback-or-revision-gap")
    if (not set(old["revoked_ids"]).issubset(new["revoked_ids"])
            or any(new["members"].get(wid) != member
                   for wid, member in old["members"].items())):
        return _deny("historical-witness-reassignment-or-revocation-rollback")
    if (old["members"] == new["members"]
            and old["revoked_ids"] == new["revoked_ids"]):
        return _deny("no-op-witness-roster-succession")
    # The v4.8 checkpoint must have been checked with exactly the old
    # roster, including previously revoked identities.
    old_keys = {wid: m["public_key_hex"] for wid, m in old["members"].items()}
    old_orgs = {wid: m["organization_id"] for wid, m in old["members"].items()}
    if (checkpoint_inputs["witness_public_keys"] != old_keys
            or checkpoint_inputs["witness_organizations"] != old_orgs
            or checkpoint_inputs["revoked_witnesses"] != set(old["revoked_ids"])):
        return _deny("historical-checkpoint-roster-substitution")
    verified = checkpoint.verify_independent_egress_history_checkpoint(
        **checkpoint_inputs)
    if not verified["independent_egress_checkpoint_valid"]:
        return _deny("invalid-historical-checkpoint-" + verified["reason"])
    raw_transition = _transition_statement(
        old_hash, new_hash, old["revision"], new["revision"])
    if not _quorum(historical_transition_signatures, old,
                   TRANSITION_DOMAIN + raw_transition):
        return _deny("invalid-historical-roster-succession-quorum")
    if not _quorum(proposed_transition_signatures, new,
                   TRANSITION_DOMAIN + raw_transition):
        return _deny("invalid-proposed-roster-succession-quorum")
    transition_hash = hashlib.sha256(TRANSITION_DOMAIN + raw_transition).hexdigest()
    try:
        manifest = json.loads(raw_publication_manifest.decode("utf-8"))
        if (type(manifest) is not dict or set(manifest) != PUB_FIELDS
                or registry._canonical(manifest) != raw_publication_manifest):
            return _deny("noncanonical-egress-publication-manifest")
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        return _deny("malformed-egress-publication-manifest")
    digest = hashlib.sha256(PUBLICATION_DOMAIN + raw_publication_manifest).hexdigest()
    if digest != expected_publication_sha256:
        return _deny("independent-egress-publication-pin-mismatch")
    if registry._canonical(manifest) != registry._canonical(
            _publication_statement(
                verified, old_hash, new_hash, old["revision"],
                new["revision"], previous_publication_sha256, transition_hash)):
        return _deny("egress-publication-checkpoint-or-roster-binding-mismatch")
    prohibited_keys = {m["public_key_hex"] for m in new["members"].values()}
    prohibited_orgs = {m["organization_id"] for m in new["members"].values()}
    for transition in checkpoint_inputs["history_inputs"]["transitions"]:
        for name in ("historical_trust_inputs", "proposed_trust_inputs"):
            trust = transition[name]
            prohibited_keys.update(trust["governance_keys"].values())
            prohibited_orgs.update(trust["governance_organizations"].values())
            p = json.loads(trust["raw_trust_policy"].decode("utf-8"))
            prohibited_keys.update(p["archive_signing_keys"].values())
            prohibited_orgs.update(p["archive_organizations"].values())
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in publication_signatures:
        if type(entry) is not dict or set(entry) != {"archive_id", "signature_hex"}:
            return _deny("malformed-egress-publication-archive")
        aid, signature = entry["archive_id"], entry["signature_hex"]
        if (type(aid) is not str or not registry.ID.fullmatch(aid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)
                or aid in seen_ids or aid in revoked_publication_archives):
            return _deny("duplicate-or-revoked-egress-publication-archive")
        key, org = publication_keys.get(aid), publication_organizations.get(aid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or key in seen_keys or key in prohibited_keys
                or org in prohibited_orgs):
            return _deny("nonindependent-egress-publication-archive")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), PUBLICATION_DOMAIN + raw_publication_manifest)
        except (InvalidSignature, ValueError):
            return _deny("invalid-egress-publication-archive-signature")
        seen_ids.add(aid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-egress-publication-organizations")
    return {"egress_checkpoint_publication_valid": True,
            "historical_publication_split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "signed-witness-succession-and-publication-not-actual-global-custody",
            "publication_sha256": digest,
            "checkpoint_sha256": verified["checkpoint_sha256"],
            "genesis_policy_sha256": verified["genesis_policy_sha256"],
            "terminal_policy_sha256": verified["terminal_policy_sha256"],
            "terminal_revision": verified["terminal_revision"],
            "historical_roster_sha256": old_hash,
            "proposed_roster_sha256": new_hash,
            "historical_roster_revision": old["revision"],
            "proposed_roster_revision": new["revision"],
            "previous_publication_sha256": previous_publication_sha256,
            "roster_transition_sha256": transition_hash,
            "publication_archive_count": len(seen_ids)}


def inspect_historical_egress_publication_split_view(left_inputs, right_inputs):
    """Detect verified competing policy histories, not just distinct manifests."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-historical-egress-publications")
    try:
        left = verify_egress_checkpoint_publication_and_witness_succession(
            **left_inputs)
        right = verify_egress_checkpoint_publication_and_witness_succession(
            **right_inputs)
    except (ValueError, TypeError, KeyError):
        return _deny("malformed-competing-historical-egress-publications")
    if not (left["egress_checkpoint_publication_valid"]
            and right["egress_checkpoint_publication_valid"]):
        return _deny("unverified-competing-egress-publications")
    if (left["previous_publication_sha256"] != right["previous_publication_sha256"]
            or left["genesis_policy_sha256"] != right["genesis_policy_sha256"]
            or left["historical_roster_sha256"] != right["historical_roster_sha256"]
            or left["historical_roster_revision"] != right["historical_roster_revision"]):
        return _deny("unrelated-egress-publication-history")
    fork = checkpoint.inspect_independent_egress_history_checkpoint_fork(
        left_inputs["checkpoint_inputs"], right_inputs["checkpoint_inputs"])
    if fork["historical_egress_checkpoint_fork_detected"]:
        return _deny("independently-published-conflicting-egress-checkpoint-histories",
                     conflicting=True)
    return _deny("distinct-publication-evidence-no-proven-policy-fork")
