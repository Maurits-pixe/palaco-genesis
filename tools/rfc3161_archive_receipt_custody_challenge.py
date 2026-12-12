#!/usr/bin/env python3
"""PALACO v4.3 — independently witnessed archive receipt custody challenge.

Re-verifies full v4.2 history and binds a caller-pinned challenge nonce,
all receipt sequence/hash pairs, and the terminal chain digest to two
separately authenticated Ed25519 custody signatures. Missing, replayed,
substituted or altered receipt indices are rejected. This is proof
of signed custody claims for the SUBMITTED history, not global completeness,
objective UTC, actual possession, or release authorization.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_archive_publication_v42",
    Path(__file__).with_name("rfc3161_archive_publication_history.py"))
history = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)
registry = history.registry

DOMAIN = b"PALACO-ARCHIVE-RECEIPT-CUSTODY-CHALLENGE-V4.3\x00"
MAX_STATEMENT_BYTES = 8192
MAX_CUSTODIANS = 16
CLAIM_FIELDS = frozenset({
    "schema_version", "challenge_nonce_sha256", "first_publication_sequence",
    "initial_previous_receipt_sha256", "genesis_roster_sha256",
    "terminal_receipt_sha256", "terminal_roster_revision", "receipt_count",
    "receipt_sequence_digest_sha256"})
ARGS = frozenset({
    "history_inputs", "raw_custody_challenge",
    "expected_custody_challenge_sha256", "challenge_nonce_sha256",
    "custody_signatures", "custodian_keys", "custodian_organizations",
    "revoked_custodians"})


def _deny(reason, conflicting=False):
    return {"archive_receipt_custody_valid": False,
            "custody_publication_conflict_detected": conflicting,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _statement(verified, nonce):
    """The sequence commitment covers every (ordinal, SHA-256) receipt pair."""
    sequence = [[item["publication_sequence"], item["receipt_sha256"]]
                for item in verified["verified_receipts"]]
    return {
        "schema_version": "4.3.0",
        "challenge_nonce_sha256": nonce,
        "first_publication_sequence": verified["initial_publication_sequence"],
        "initial_previous_receipt_sha256":
            verified["expected_initial_previous_receipt_sha256"],
        "genesis_roster_sha256": verified["genesis_roster_sha256"],
        "terminal_receipt_sha256": verified["terminal_receipt_sha256"],
        "terminal_roster_revision": verified["terminal_roster_revision"],
        "receipt_count": verified["receipt_count"],
        "receipt_sequence_digest_sha256": hashlib.sha256(
            b"PALACO-ARCHIVE-RECEIPT-ORDINAL-SEQUENCE-V4.3\x00"
            + registry._canonical(sequence)).hexdigest()
    }


def verify_independent_archive_receipt_custody(
        history_inputs, raw_custody_challenge,
        expected_custody_challenge_sha256, challenge_nonce_sha256,
        custody_signatures, custodian_keys, custodian_organizations,
        revoked_custodians):
    """Check independent signatures on the exact authenticated history and challenge.

    All pins, nonce freshness/custody, signers, organizations and
    revocations must be authenticated OUTSIDE this module.
    """
    if (type(history_inputs) is not dict
            or set(history_inputs) != history.HISTORY_KEYS
            or type(raw_custody_challenge) is not bytes
            or not 1 <= len(raw_custody_challenge) <= MAX_STATEMENT_BYTES
            or type(expected_custody_challenge_sha256) is not str
            or not registry.HEX64.fullmatch(expected_custody_challenge_sha256)
            or type(challenge_nonce_sha256) is not str
            or not registry.HEX64.fullmatch(challenge_nonce_sha256)
            or type(custody_signatures) is not list
            or not 2 <= len(custody_signatures) <= MAX_CUSTODIANS
            or type(custodian_keys) is not dict
            or type(custodian_organizations) is not dict
            or type(revoked_custodians) not in (set, frozenset)):
        return _deny("invalid-or-unanchored-custody-challenge-policy")
    try:
        submitted = json.loads(raw_custody_challenge.decode("utf-8"))
        if (type(submitted) is not dict or set(submitted) != CLAIM_FIELDS
                or registry._canonical(submitted) != raw_custody_challenge):
            return _deny("noncanonical-custody-challenge")
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("malformed-custody-challenge")
    digest = hashlib.sha256(DOMAIN + raw_custody_challenge).hexdigest()
    if digest != expected_custody_challenge_sha256:
        return _deny("independent-custody-challenge-pin-mismatch")
    if submitted["challenge_nonce_sha256"] != challenge_nonce_sha256:
        return _deny("custody-challenge-nonce-mismatch")
    verified = history.verify_independent_archive_publication_history(**history_inputs)
    if not verified["archive_publication_history_valid"]:
        return _deny("archive-history-" + verified["reason"])
    if registry._canonical(submitted) != registry._canonical(
            _statement(verified, challenge_nonce_sha256)):
        return _deny("custody-challenge-receipt-history-mismatch")

    # Custody challenge signers must be separate from receipt and
    # publisher archive signers; no archive role is promoted implicitly.
    prohibited_keys = set(history_inputs["receipt_archive_keys"].values())
    prohibited_orgs = set(history_inputs["receipt_archive_organizations"].values())
    for entry in history_inputs["entries"]:
        pub = entry["publication_inputs"]
        prohibited_keys.update(pub["trusted_publication_keys"].values())
        prohibited_orgs.update(pub["publication_organizations"].values())
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in custody_signatures:
        if type(entry) is not dict or set(entry) != {"custodian_id", "signature_hex"}:
            return _deny("malformed-custody-signer-entry")
        cid, sig = entry["custodian_id"], entry["signature_hex"]
        if (type(cid) is not str or not registry.ID.fullmatch(cid)
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
            return _deny("invalid-custody-signature-encoding")
        if cid in seen_ids or cid in revoked_custodians:
            return _deny("duplicate-or-revoked-custodian")
        key = custodian_keys.get(cid)
        org = custodian_organizations.get(cid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-authenticated-custodian")
        if key in seen_keys or key in prohibited_keys or org in prohibited_orgs:
            return _deny("reused-or-nonindependent-custodian")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + raw_custody_challenge)
        except (ValueError, InvalidSignature):
            return _deny("invalid-custody-challenge-signature")
        seen_ids.add(cid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-custodian-organizations")
    return {"archive_receipt_custody_valid": True,
            "custody_publication_conflict_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "independent-custody-claims-for-submitted-receipts-no-completeness-proof",
            "custody_challenge_sha256": digest,
            "challenge_nonce_sha256": challenge_nonce_sha256,
            "receipt_sequence_digest_sha256":
                submitted["receipt_sequence_digest_sha256"],
            "first_publication_sequence": verified["initial_publication_sequence"],
            "terminal_receipt_sha256": verified["terminal_receipt_sha256"],
            "terminal_roster_revision": verified["terminal_roster_revision"],
            "receipt_count": verified["receipt_count"],
            "custodian_count": len(seen_ids),
            "custodian_organization_count": len(seen_orgs)}


def inspect_archive_receipt_custody_conflict(left_inputs, right_inputs):
    """Distinguish a proven roster fork from a different legitimate challenge."""
    if (type(left_inputs) is not dict or type(right_inputs) is not dict
            or set(left_inputs) != ARGS or set(right_inputs) != ARGS):
        return _deny("invalid-competing-custody-evidence")
    try:
        left = verify_independent_archive_receipt_custody(**left_inputs)
        right = verify_independent_archive_receipt_custody(**right_inputs)
    except (TypeError, ValueError, KeyError):
        return _deny("malformed-competing-custody-evidence")
    if not (left["archive_receipt_custody_valid"]
            and right["archive_receipt_custody_valid"]):
        return _deny("unverified-competing-custody-evidence")
    if (left["first_publication_sequence"] != right["first_publication_sequence"]
            or left_inputs["history_inputs"]["expected_initial_previous_receipt_sha256"]
            != right_inputs["history_inputs"]["expected_initial_previous_receipt_sha256"]):
        return _deny("distinct-custody-history-genesis")
    if left["receipt_sequence_digest_sha256"] == right["receipt_sequence_digest_sha256"]:
        return _deny("same-receipts-or-independent-challenge-no-conflict")
    fork = history.inspect_independent_archive_publication_history_split_view(
        left_inputs["history_inputs"], right_inputs["history_inputs"])
    if fork["archive_publication_split_view_detected"]:
        return _deny("independently-custodied-conflicting-receipt-history",
                     conflicting=True)
    return _deny("different-valid-custody-evidence-no-proven-roster-fork")
