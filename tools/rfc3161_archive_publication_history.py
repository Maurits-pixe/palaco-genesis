#!/usr/bin/env python3
"""PALACO v4.2 — independent append-only publication receipt history.

Every entry re-verifies the full v4.1 witnessed checkpoint-chain
publication and cryptographically signs the exact publication digest,
the exact v4.1 archive signatures and the preceding receipt digest.
A consecutive sequence is checked, with append-only history and
bounded re-publication. Signed receipts do not prove global delivery,
observation time or permission: GO-13 HOLD/DENY always.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_chain_publication_v41",
    Path(__file__).with_name("rfc3161_checkpoint_chain_publication_attestation.py"))
publication = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publication)
registry = publication.registry

DOMAIN = b"PALACO-ARCHIVE-PUBLICATION-HISTORY-RECEIPT-V4.2\x00"
SIGNATURES_DOMAIN = b"PALACO-V4.1-ARCHIVE-SIGNATURE-SET-V4.2\x00"
MAX_RECEIPTS = 32
MAX_RECEIPT_BYTES = 4096
MAX_ARCHIVES = 16
ENTRY_KEYS = frozenset({
    "publication_inputs", "raw_receipt", "expected_receipt_sha256",
    "receipt_signatures"})
RECEIPT_KEYS = frozenset({
    "schema_version", "publication_sequence", "previous_receipt_sha256",
    "publication_manifest_sha256", "publication_signature_set_sha256",
    "genesis_roster_sha256", "initial_previous_checkpoint_sha256",
    "terminal_checkpoint_sha256", "terminal_roster_sha256",
    "terminal_roster_revision", "checkpoint_count"})
HISTORY_KEYS = frozenset({
    "entries", "initial_publication_sequence",
    "expected_initial_previous_receipt_sha256",
    "expected_genesis_roster_sha256", "expected_terminal_receipt_sha256",
    "receipt_archive_keys", "receipt_archive_organizations",
    "revoked_receipt_archives"})


def _deny(reason, conflicting=False):
    return {"archive_publication_history_valid": False,
            "archive_publication_split_view_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _receipt_statement(verified, publication_inputs, sequence, previous):
    return {
        "schema_version": "4.2.0",
        "publication_sequence": sequence,
        "previous_receipt_sha256": previous,
        "publication_manifest_sha256": verified["publication_manifest_sha256"],
        "publication_signature_set_sha256": hashlib.sha256(
            SIGNATURES_DOMAIN
            + registry._canonical(publication_inputs["publication_signatures"])).hexdigest(),
        "genesis_roster_sha256": verified["genesis_roster_sha256"],
        "initial_previous_checkpoint_sha256":
            verified["initial_previous_checkpoint_sha256"],
        "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
        "terminal_roster_sha256": verified["terminal_roster_sha256"],
        "terminal_roster_revision": verified["terminal_roster_revision"],
        "checkpoint_count": verified["checkpoint_count"]
    }


def _verified_entries(inputs):
    if (type(inputs) is not dict or set(inputs) != HISTORY_KEYS
            or type(inputs["entries"]) is not list
            or not 2 <= len(inputs["entries"]) <= MAX_RECEIPTS
            or type(inputs["initial_publication_sequence"]) is not int
            or not 0 <= inputs["initial_publication_sequence"] <= 1000000
            or any(type(inputs[k]) is not str
                   or not registry.HEX64.fullmatch(inputs[k])
                   for k in ("expected_initial_previous_receipt_sha256",
                             "expected_genesis_roster_sha256",
                             "expected_terminal_receipt_sha256"))
            or type(inputs["receipt_archive_keys"]) is not dict
            or type(inputs["receipt_archive_organizations"]) is not dict
            or type(inputs["revoked_receipt_archives"]) not in (set, frozenset)):
        return _deny("invalid-or-unanchored-publication-history-policy")
    previous = inputs["expected_initial_previous_receipt_sha256"]
    genesis = inputs["expected_genesis_roster_sha256"]
    previous_publication = None
    checked = []
    for offset, entry in enumerate(inputs["entries"]):
        sequence = inputs["initial_publication_sequence"] + offset
        if type(entry) is not dict or set(entry) != ENTRY_KEYS:
            return _deny("malformed-publication-history-entry-" + str(offset))
        pub_inputs = entry["publication_inputs"]
        raw = entry["raw_receipt"]
        pin = entry["expected_receipt_sha256"]
        signatures = entry["receipt_signatures"]
        if (type(pub_inputs) is not dict or set(pub_inputs) != publication.ARGS
                or type(raw) is not bytes
                or not 1 <= len(raw) <= MAX_RECEIPT_BYTES
                or type(pin) is not str or not registry.HEX64.fullmatch(pin)
                or type(signatures) is not list
                or not 2 <= len(signatures) <= MAX_ARCHIVES):
            return _deny("invalid-publication-history-entry-policy-" + str(offset))
        try:
            statement = json.loads(raw.decode("utf-8"))
            if (type(statement) is not dict or set(statement) != RECEIPT_KEYS
                    or registry._canonical(statement) != raw):
                return _deny("noncanonical-publication-history-receipt-" + str(offset))
        except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
            return _deny("malformed-publication-history-receipt-" + str(offset))
        digest = hashlib.sha256(DOMAIN + raw).hexdigest()
        if pin != digest:
            return _deny("independent-publication-history-receipt-pin-mismatch-" + str(offset))
        if (statement["publication_sequence"] != sequence
                or statement["previous_receipt_sha256"] != previous):
            return _deny("publication-history-link-or-sequence-rollback-" + str(offset))
        verified = publication.verify_independent_checkpoint_chain_publication(**pub_inputs)
        if not verified["checkpoint_chain_publication_valid"]:
            return _deny("invalid-published-history-" + str(offset) + "-" + verified["reason"])
        if verified["genesis_roster_sha256"] != genesis:
            return _deny("publication-history-genesis-substitution-" + str(offset))
        if registry._canonical(statement) != registry._canonical(
                _receipt_statement(verified, pub_inputs, sequence, previous)):
            return _deny("publication-history-verified-statement-mismatch-" + str(offset))
        if previous_publication is not None:
            if (verified["initial_previous_checkpoint_sha256"] !=
                    previous_publication["initial_previous_checkpoint_sha256"]):
                return _deny("publication-history-predecessor-substitution-" + str(offset))
            older = previous_publication["verified_history"]
            fresh = publication.chain.verify_historical_time_roster_checkpoint_chain(
                **pub_inputs["chain_inputs"])
            if not fresh["time_roster_checkpoint_chain_valid"]:
                return _deny("invalid-publication-chain-extension-" + str(offset))
            newer = fresh["verified_history"]
            if (len(newer) not in (len(older), len(older) + 1)
                    or newer[:len(older)] != older):
                return _deny("publication-history-rollback-or-fork-" + str(offset))
            if (verified["terminal_roster_revision"] !=
                    previous_publication["terminal_roster_revision"] +
                    (len(newer) - len(older))):
                return _deny("publication-history-revision-gap-" + str(offset))
            if (len(newer) == len(older)
                    and (verified["terminal_checkpoint_sha256"] !=
                         previous_publication["terminal_checkpoint_sha256"]
                         or verified["publication_manifest_sha256"] !=
                         previous_publication["publication_manifest_sha256"])):
                return _deny("publication-history-same-revision-equivocation-" + str(offset))
        else:
            fresh = publication.chain.verify_historical_time_roster_checkpoint_chain(
                **pub_inputs["chain_inputs"])
            if not fresh["time_roster_checkpoint_chain_valid"]:
                return _deny("invalid-publication-chain-" + str(offset))
        # Receipt custodians may not silently take over publication-witness roles.
        prohibited_keys = set(pub_inputs["trusted_publication_keys"].values())
        prohibited_orgs = set(pub_inputs["publication_organizations"].values())
        seen_ids, seen_keys, seen_orgs = set(), set(), set()
        for signature in signatures:
            if type(signature) is not dict or set(signature) != {"archive_id", "signature_hex"}:
                return _deny("invalid-publication-history-signature-entry-" + str(offset))
            aid, sig = signature["archive_id"], signature["signature_hex"]
            if (type(aid) is not str or not registry.ID.fullmatch(aid)
                    or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
                return _deny("invalid-publication-history-signature-encoding-" + str(offset))
            if aid in seen_ids or aid in inputs["revoked_receipt_archives"]:
                return _deny("duplicate-or-revoked-receipt-archive-" + str(offset))
            key = inputs["receipt_archive_keys"].get(aid)
            org = inputs["receipt_archive_organizations"].get(aid)
            if (type(key) is not str or not registry.HEX64.fullmatch(key)
                    or type(org) is not str or not registry.ID.fullmatch(org)):
                return _deny("missing-authenticated-receipt-archive-" + str(offset))
            if key in seen_keys or key in prohibited_keys or org in prohibited_orgs:
                return _deny("reused-or-nonindependent-receipt-archive-" + str(offset))
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                    bytes.fromhex(sig), DOMAIN + raw)
            except (InvalidSignature, ValueError):
                return _deny("invalid-publication-history-signature-" + str(offset))
            seen_ids.add(aid)
            seen_keys.add(key)
            seen_orgs.add(org)
        if len(seen_orgs) < 2:
            return _deny("insufficient-independent-receipt-archives-" + str(offset))
        previous = digest
        previous_publication = {
            **verified, "verified_history": fresh["verified_history"]
        }
        checked.append({
            "publication_sequence": sequence,
            "receipt_sha256": digest,
            "publication_manifest_sha256": verified["publication_manifest_sha256"],
            "terminal_checkpoint_sha256": verified["terminal_checkpoint_sha256"],
            "terminal_roster_sha256": verified["terminal_roster_sha256"],
            "terminal_roster_revision": verified["terminal_roster_revision"],
            "checkpoint_count": verified["checkpoint_count"]})
    if previous != inputs["expected_terminal_receipt_sha256"]:
        return _deny("independent-terminal-publication-receipt-pin-mismatch")
    return {"archive_publication_history_valid": True,
            "archive_publication_split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "submitted-archival-publication-receipts-verified-no-global-completeness",
            "initial_publication_sequence": inputs["initial_publication_sequence"],
            "expected_initial_previous_receipt_sha256":
                inputs["expected_initial_previous_receipt_sha256"],
            "genesis_roster_sha256": genesis,
            "terminal_receipt_sha256": previous,
            "terminal_roster_sha256": checked[-1]["terminal_roster_sha256"],
            "terminal_roster_revision": checked[-1]["terminal_roster_revision"],
            "receipt_count": len(checked),
            "verified_receipts": checked}


def verify_independent_archive_publication_history(
        entries, initial_publication_sequence,
        expected_initial_previous_receipt_sha256, expected_genesis_roster_sha256,
        expected_terminal_receipt_sha256, receipt_archive_keys,
        receipt_archive_organizations, revoked_receipt_archives):
    """Read-only verify supplied signed append-only receipt sequence."""
    return _verified_entries(locals())


def inspect_independent_archive_publication_history_split_view(left_inputs, right_inputs):
    """Only call a fork when two independently verified shared-prefix publications diverge."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != HISTORY_KEYS or set(right_inputs) != HISTORY_KEYS):
        return _deny("invalid-competing-publication-history")
    left = _verified_entries(left_inputs)
    right = _verified_entries(right_inputs)
    if not (left["archive_publication_history_valid"]
            and right["archive_publication_history_valid"]):
        return _deny("unverified-competing-publication-history")
    if (left["initial_publication_sequence"] != right["initial_publication_sequence"]
            or left["expected_initial_previous_receipt_sha256"] !=
            right["expected_initial_previous_receipt_sha256"]
            or left["genesis_roster_sha256"] != right["genesis_roster_sha256"]):
        return _deny("unrelated-archive-publication-history")
    for a, b in zip(left["verified_receipts"], right["verified_receipts"]):
        if a["publication_manifest_sha256"] != b["publication_manifest_sha256"]:
            pub_a = left_inputs["entries"][
                a["publication_sequence"] - left["initial_publication_sequence"]]["publication_inputs"]
            pub_b = right_inputs["entries"][
                b["publication_sequence"] - right["initial_publication_sequence"]]["publication_inputs"]
            fork = publication.inspect_independent_checkpoint_chain_publication_split_view(
                pub_a, pub_b)
            if fork["publication_split_view_detected"]:
                return _deny("independently-receipted-competing-publication-heads", True)
            return _deny("distinct-publication-manifests-not-proven-roster-fork")
    return _deny("same-history-or-valid-prefix-republication")
