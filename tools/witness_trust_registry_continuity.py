#!/usr/bin/env python3
"""PALACO INDUSTRIE v2.1 — offline witness-trust registry continuity.

Verifies independently pinned, governance-signed, append-only registry
transitions. No trust root is issued or selected and no release is authorized.
"""
import hashlib
import json
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"PALACO-WITNESS-TRUST-REGISTRY-V2.1\x00"
TRANSITION_DOMAIN = b"PALACO-WITNESS-TRUST-TRANSITION-V2.1\x00"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX128 = re.compile(r"[0-9a-f]{128}\Z")
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
MAX_RAW = 64 * 1024
MAX_MEMBERS = 256
MAX_GOVERNORS = 16


def _result(ok, reason, **data):
    return {"registry_transition_valid": ok, "reason": reason,
            "release_gate": "HOLD", "authorization_granted": False,
            "automatic_restore": False, "recovery_approved": False,
            "state": "pending-review" if ok else "quarantined", **data}


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _decode(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_RAW:
        raise ValueError("invalid-registry-byte-budget")
    try:
        # Exact byte equality rejects alternative encoding, duplicate fields,
        # type confusion and noncanonical numeric representations.
        obj = json.loads(raw.decode("utf-8"))
        if _canonical(obj) != raw:
            raise ValueError("noncanonical-registry-json")
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        if isinstance(exc, ValueError) and str(exc) == "noncanonical-registry-json":
            raise
        raise ValueError("invalid-registry-json") from exc
    if type(obj) is not dict or set(obj) != {
            "schema_version", "revision", "previous_digest",
            "members", "revoked_ids"}:
        raise ValueError("invalid-registry-schema")
    if (obj["schema_version"] != "2.1.0"
            or type(obj["revision"]) is not int
            or not 0 <= obj["revision"] <= 1000000
            or type(obj["previous_digest"]) is not str
            or not HEX64.fullmatch(obj["previous_digest"])
            or type(obj["members"]) is not dict
            or not 1 <= len(obj["members"]) <= MAX_MEMBERS
            or type(obj["revoked_ids"]) is not list
            or len(obj["revoked_ids"]) > MAX_MEMBERS):
        raise ValueError("invalid-registry-fields")
    keys = set()
    for name, entry in obj["members"].items():
        if (type(name) is not str or not ID.fullmatch(name)
                or type(entry) is not dict or set(entry) != {"key_hex", "organization"}
                or type(entry["key_hex"]) is not str
                or not HEX64.fullmatch(entry["key_hex"])
                or entry["key_hex"] in keys
                or type(entry["organization"]) is not str
                or not ID.fullmatch(entry["organization"])):
            raise ValueError("invalid-registry-members")
        keys.add(entry["key_hex"])
    revoked = obj["revoked_ids"]
    if (any(type(x) is not str or not ID.fullmatch(x) or x not in obj["members"]
            for x in revoked) or revoked != sorted(set(revoked))):
        raise ValueError("invalid-registry-revocations")
    return obj


def verify_witness_trust_registry_transition(
        previous_raw, proposed_raw, expected_previous_sha256,
        expected_proposed_sha256, governance_signatures,
        governance_keys, governance_organizations, revoked_governors):
    """Check strict register extension and two independent governance signers.

    All expected digests, governance keys, affiliations and revocations
    MUST be independently authenticated and rollback-resistant.
    """
    if any(type(x) is not str or not HEX64.fullmatch(x)
           for x in (expected_previous_sha256, expected_proposed_sha256)):
        return _result(False, "missing-independent-registry-pins")
    if (type(governance_signatures) is not list
            or not 2 <= len(governance_signatures) <= MAX_GOVERNORS
            or type(governance_keys) is not dict
            or type(governance_organizations) is not dict
            or type(revoked_governors) not in (set, frozenset)):
        return _result(False, "invalid-governance-trust-policy")
    try:
        old, new = _decode(previous_raw), _decode(proposed_raw)
    except ValueError as exc:
        return _result(False, str(exc))
    if (hashlib.sha256(DOMAIN + previous_raw).hexdigest() != expected_previous_sha256
            or hashlib.sha256(DOMAIN + proposed_raw).hexdigest() != expected_proposed_sha256):
        return _result(False, "independent-registry-pin-mismatch")
    if (new["revision"] != old["revision"] + 1
            or new["previous_digest"] != expected_previous_sha256):
        return _result(False, "registry-revision-or-link-rollback")
    if (not set(old["members"]).issubset(new["members"])
            or any(new["members"][k] != v for k, v in old["members"].items())):
        return _result(False, "historical-witness-trust-rewritten")
    if not set(old["revoked_ids"]).issubset(new["revoked_ids"]):
        return _result(False, "historical-witness-revocation-reversed")
    if (new["members"] == old["members"]
            and new["revoked_ids"] == old["revoked_ids"]):
        return _result(False, "unchanged-witness-trust-revision")

    statement = _canonical({
        "schema_version": "2.1.0",
        "previous_digest": expected_previous_sha256,
        "proposed_digest": expected_proposed_sha256,
        "previous_revision": old["revision"],
        "proposed_revision": new["revision"],
    })
    message = TRANSITION_DOMAIN + statement
    identities, keys, organizations = set(), set(), set()
    for signature in governance_signatures:
        if type(signature) is not dict or set(signature) != {"governor_id", "signature_hex"}:
            return _result(False, "invalid-governance-attestation-entry")
        gid, sig = signature["governor_id"], signature["signature_hex"]
        if (type(gid) is not str or not ID.fullmatch(gid)
                or type(sig) is not str or not HEX128.fullmatch(sig)):
            return _result(False, "invalid-governance-attestation-encoding")
        if gid in identities or gid in revoked_governors:
            return _result(False, "duplicate-or-revoked-governor")
        key = governance_keys.get(gid)
        org = governance_organizations.get(gid)
        if (type(key) is not str or not HEX64.fullmatch(key)
                or type(org) is not str or not ID.fullmatch(org)):
            return _result(False, "missing-governance-trust-root")
        if key in keys:
            return _result(False, "duplicate-governance-signing-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), message)
        except (InvalidSignature, ValueError):
            return _result(False, "invalid-governance-signature")
        identities.add(gid)
        keys.add(key)
        organizations.add(org)
    if len(organizations) < 2:
        return _result(False, "insufficient-independent-governance-organizations")
    return _result(True, "independently-pinned-governance-transition-review-only",
                   previous_revision=old["revision"], proposed_revision=new["revision"],
                   previous_digest=expected_previous_sha256,
                   proposed_digest=expected_proposed_sha256,
                   governor_count=len(identities),
                   governor_organization_count=len(organizations))
