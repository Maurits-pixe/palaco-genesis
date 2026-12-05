"""PALACO Bluetooth v13.4: complete historic checkpoint-custody role coverage.

A deny-only, independently pinned manifest enumerates *every* public key in
both explicit v12.8 archival proof roles for a selected original checkpoint.
Each key requires its own independently pinned v13.3 governance-to-proof-role
certificate, validated against the same immutable v13.2 root and source graph.
A dual-governor signature binds the exact closed inventory. Missing, extra,
reused or mismatched role certificates cannot yield complete coverage.

This covers the two named v12.8 roles, not arbitrary future evidence roles
or proof that every roster key signed an individual receipt. GO-13 HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_governance_role_binding_v133 import (
    ALLOWED_ROLES, ROLE_FIELDS, verify_role_binding, sign_role_binding,
)

VERSION = "PALACO-BT-CI-HISTORIC-ROLE-ROSTER-COVERAGE-V1"
FIELDS = {"version", "v132_digest", "source_index", "epoch_sequence",
          "checkpoint_digest", "role_certificates", "governor_ids",
          "decision", "authorization", "signatures"}
MAX_BYTES = 65536
MAX_ROLES = 128


def required_roles(source: dict, index: int) -> list[dict]:
    """Inventory of authorized roster identities, NOT receipt signer claims."""
    if type(source) is not dict or type(index) is not int or index < 0:
        raise EvidenceRejected("invalid historic role source")
    checkpoint = source.get("checkpoint")
    if type(checkpoint) is not bytes:
        raise EvidenceRejected("historic signed checkpoint missing")
    result = []
    for role in sorted(ALLOWED_ROLES):
        roster = source.get(role)
        if (type(roster) is not dict or not 2 <= len(roster) <= MAX_ROLES
                or any(type(identity) is not str
                       or not isinstance(key, Ed25519PublicKey)
                       or public_id(key) != identity
                       for identity, key in roster.items())):
            raise EvidenceRejected("incomplete or inconsistent historical role roster")
        for identity in sorted(roster):
            result.append({"role": role, "key_id": identity})
    if len(result) > MAX_ROLES:
        raise EvidenceRejected("historical role coverage exceeds bounded limit")
    return result


def _body(v132_digest: str, index: int, source: dict,
          certs: dict[str, bytes],
          governors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(v132_digest)
    roster = required_roles(source, index)
    expected = {f"{entry['role']}:{entry['key_id']}" for entry in roster}
    if (type(certs) is not dict or set(certs) != expected
            or type(governors) is not dict or len(governors) != 2
            or any(type(k) is not str or not isinstance(v, Ed25519PublicKey)
                   or k != public_id(v) for k, v in governors.items())):
        raise EvidenceRejected("missing, extra or duplicate governance proof-role certificate")
    entries = []
    for entry in roster:
        key = f"{entry['role']}:{entry['key_id']}"
        certificate = certs[key]
        if type(certificate) is not bytes or not certificate:
            raise EvidenceRejected("historic proof-role certificate missing")
        parsed = strictly_parse(certificate, ROLE_FIELDS)
        if (serialize(parsed) != certificate or parsed["source_index"] != index
                or parsed["epoch_sequence"] != index + 1
                or parsed["source_role"] != entry["role"]
                or parsed["proof_key_id"] != entry["key_id"]
                or parsed["source_checkpoint_digest"] != digest(source["checkpoint"])
                or parsed["v132_digest"] != v132_digest):
            raise EvidenceRejected("historic role certificate covers different source or key")
        entries.append({"role": entry["role"], "key_id": entry["key_id"],
                        "certificate_digest": digest(certificate)})
    return {"version": VERSION, "v132_digest": v132_digest,
            "source_index": index, "epoch_sequence": index + 1,
            "checkpoint_digest": digest(source["checkpoint"]),
            "role_certificates": entries, "governor_ids": sorted(governors),
            "decision": "HOLD", "authorization": "DENY"}


def create_coverage(v132_digest: str, source: dict, index: int,
                    certificates: dict[str, bytes],
                    governors: tuple[Ed25519PrivateKey, Ed25519PrivateKey]) -> bytes:
    if type(governors) is not tuple or len(governors) != 2:
        raise EvidenceRejected("two distinct role inventory governors required")
    roster = {public_id(k.public_key()): k.public_key() for k in governors}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate historical role inventory governor")
    body = _body(v132_digest, index, source, certificates, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in governors}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("historical role coverage manifest oversized")
    return raw


def verify_coverage(raw: bytes, independent_coverage_digest: str,
                    v132_zip: bytes, v132_verification_args: dict,
                    original_source_descriptors: list[dict],
                    trusted_genesis: dict[str, Ed25519PublicKey],
                    pinned_genesis_digest: str, pinned_transition_head: str,
                    pinned_transition_count: int,
                    certificates: dict[str, bytes],
                    independent_certificate_pins: dict[str, str]) -> dict:
    check_hex(independent_coverage_digest)
    if type(raw) is not bytes or len(raw) > MAX_BYTES or digest(raw) != independent_coverage_digest:
        raise EvidenceRejected("historical role coverage manifest not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical role coverage manifest")
    index = doc["source_index"]
    if (type(index) is not int or type(original_source_descriptors) is not list
            or not 0 <= index < len(original_source_descriptors)
            or type(v132_verification_args) is not dict
            or v132_verification_args.get("checkpoint_sequence") != index + 1):
        raise EvidenceRejected("historical role coverage source/epoch mismatch")
    if type(independent_certificate_pins) is not dict or set(independent_certificate_pins) != set(certificates):
        raise EvidenceRejected("missing independently retained per-role certificate pins")
    signatures = doc["signatures"]
    if type(signatures) is not dict or len(signatures) != 2:
        raise EvidenceRejected("historical inventory governance quorum incomplete")
    active = _governance_roster_at_epoch(
        v132_zip, trusted_genesis, pinned_genesis_digest,
        pinned_transition_head, pinned_transition_count, index + 1)
    governors = {}
    for identity in signatures:
        if type(identity) is not str or identity not in active:
            raise EvidenceRejected("revoked/untrusted historical inventory governor")
        governors[identity] = active[identity]
    expected = _body(digest(v132_zip), index,
                     original_source_descriptors[index], certificates, governors)
    if {k: v for k, v in doc.items() if k != "signatures"} != expected:
        raise EvidenceRejected("historical roster coverage manifest substitution")
    for identity, key in governors.items():
        try:
            sig = signatures[identity]
            if type(sig) is not str:
                raise ValueError("invalid signature type")
            binary = base64.b64decode(sig, validate=True)
            if len(binary) != 64:
                raise ValueError("wrong Ed25519 signature length")
            key.verify(binary, serialize(expected))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("invalid historical role inventory signature") from exc
    for entry in expected["role_certificates"]:
        identity = f"{entry['role']}:{entry['key_id']}"
        pin = independent_certificate_pins[identity]
        check_hex(pin)
        if pin != entry["certificate_digest"]:
            raise EvidenceRejected("independent historical role pin mismatch")
        verified = verify_role_binding(
            certificates[identity], pin, v132_zip, v132_verification_args,
            original_source_descriptors, trusted_genesis,
            pinned_genesis_digest, pinned_transition_head,
            pinned_transition_count)
        if (verified["source_role"] != entry["role"]
                or verified["proof_key_id"] != entry["key_id"]
                or verified["checkpoint_digest"] != expected["checkpoint_digest"]):
            raise EvidenceRejected("certificate not bound to actual historical role")
    return {"status": "VERIFIED_PINNED_COMPLETE_HISTORIC_ROLE_ROSTER",
            "source_index": index, "roles": len(expected["role_certificates"]),
            "v132_digest": digest(v132_zip),
            "coverage_digest": independent_coverage_digest,
            "decision": "HOLD", "authorization": "DENY"}


def _governance_roster_at_epoch(v132_zip: bytes,
                                trusted_genesis: dict[str, Ed25519PublicKey],
                                pinned_genesis_digest: str,
                                pinned_transition_head: str,
                                pinned_transition_count: int, sequence: int):
    from witness_publication_archive_receipt_governance_role_binding_v133 import _bundle_transitions
    from witness_publication_archive_receipt_governance_bundle_v132 import verify_timeline
    transitions = _bundle_transitions(v132_zip, trusted_genesis,
                                      pinned_transition_count, pinned_genesis_digest)
    return verify_timeline(transitions, trusted_genesis,
                           pinned_genesis_digest, pinned_transition_head,
                           pinned_transition_count, sequence)["active_keys"]
