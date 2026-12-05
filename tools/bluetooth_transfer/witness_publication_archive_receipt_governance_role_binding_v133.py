"""PALACO Bluetooth v13.3 — independently pinned governance-to-proof-role binding.

Verifies a dual-governor signed authorization for an *actual* historical
v12.8 proof key, at the exact position and logical epoch it was used.
First replays the entire independently pinned v13.2 -> v13.1 -> v13.0
evidence chain. Then replays the original governance transitions against
the independently rooted genesis, checks the approved governor identities,
and matches the signed proof-key identity to the public key in the original
source descriptor. Independent role certificate and bundle pins are mandatory.

This is a read-only role consistency check, NOT automatic authorization,
remote custody, proof of timestamps or production release.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from io import BytesIO
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_governance_bundle_v132 import (
    verify_bundle as verify_governance_bundle,
    verify_timeline, genesis_bytes,
)

VERSION = "PALACO-BT-CI-GOVERNANCE-TO-HISTORIC-PROOF-ROLE-V1"
ROLE_FIELDS = {"version", "v132_digest", "governance_genesis",
               "governance_head", "epoch_sequence", "source_index",
               "source_role", "source_checkpoint_digest", "proof_key_id",
               "governor_ids", "decision", "authorization", "signatures"}
BODY_FIELDS = ROLE_FIELDS - {"signatures"}
ALLOWED_ROLES = frozenset({"checkpoint_custodians", "receipt_custodians"})
MAX_ROLE_BYTES = 8192
MAX_SOURCE_INDEX = 10000


def _proof(source: dict, index: int, role: str,
           proof_identity: str) -> tuple[str, Ed25519PublicKey]:
    if (type(index) is not int or not 0 <= index < MAX_SOURCE_INDEX
            or type(role) is not str or role not in ALLOWED_ROLES
            or type(proof_identity) is not str
            or type(source) is not dict):
        raise EvidenceRejected("invalid historical proof role selector")
    raw = source.get("checkpoint")
    roster = source.get(role)
    if (type(raw) is not bytes or not raw
            or type(roster) is not dict or proof_identity not in roster):
        raise EvidenceRejected("original signed checkpoint or proof role missing")
    key = roster[proof_identity]
    if not isinstance(key, Ed25519PublicKey) or public_id(key) != proof_identity:
        raise EvidenceRejected("proof key substituted in historical role")
    return digest(raw), key


def _body(v132_digest: str, genesis_digest: str, governance_head: str,
          epoch_sequence: int, source_index: int, role: str,
          checkpoint_hash: str, proof_identity: str,
          approved_governors: dict[str, Ed25519PublicKey]) -> dict:
    for value in (v132_digest, genesis_digest, governance_head, checkpoint_hash):
        check_hex(value)
    if (type(epoch_sequence) is not int or not 1 <= epoch_sequence <= MAX_SOURCE_INDEX
            or type(source_index) is not int or not 0 <= source_index < MAX_SOURCE_INDEX
            or epoch_sequence != source_index + 1
            or type(role) is not str or role not in ALLOWED_ROLES
            or type(proof_identity) is not str
            or type(approved_governors) is not dict
            or len(approved_governors) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or identity != public_id(key)
                   for identity, key in approved_governors.items())):
        raise EvidenceRejected("role certificate epoch or governance quorum invalid")
    return {"version": VERSION, "v132_digest": v132_digest,
            "governance_genesis": genesis_digest,
            "governance_head": governance_head,
            "epoch_sequence": epoch_sequence,
            "source_index": source_index,
            "source_role": role,
            "source_checkpoint_digest": checkpoint_hash,
            "proof_key_id": proof_identity,
            "governor_ids": sorted(approved_governors),
            "decision": "HOLD", "authorization": "DENY"}


def sign_role_binding(v132_digest: str, genesis_digest: str,
                      governance_head: str, source: dict,
                      source_index: int, role: str, proof_identity: str,
                      active_governance_keys: dict[str, Ed25519PublicKey],
                      governors: tuple[Ed25519PrivateKey,
                                       Ed25519PrivateKey]) -> bytes:
    """Sign a *candidate* role certificate; verification never self-pins it."""
    if type(governors) is not tuple or len(governors) != 2:
        raise EvidenceRejected("two role governors required")
    approved = {public_id(k.public_key()): k.public_key() for k in governors}
    if (len(approved) != 2 or type(active_governance_keys) is not dict
            or any(identity not in active_governance_keys
                   or active_governance_keys[identity].public_bytes_raw()
                       != key.public_bytes_raw()
                   for identity, key in approved.items())):
        raise EvidenceRejected("role governors must be active in governance epoch")
    checkpoint_hash, _ = _proof(source, source_index, role, proof_identity)
    body = _body(v132_digest, genesis_digest, governance_head,
                 source_index + 1, source_index, role, checkpoint_hash,
                 proof_identity, approved)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in governors}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_ROLE_BYTES:
        raise EvidenceRejected("signed proof role certificate oversized")
    return raw


def _bundle_transitions(raw: bytes, trusted_genesis: dict,
                        trusted_transition_count: int,
                        independent_genesis_digest: str) -> list[bytes]:
    """Bind all governance entries used in role checks to the exact v13.2 ZIP."""
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise EvidenceRejected("duplicated governance role source")
            if archive.read("genesis-v132.json") != genesis_bytes(trusted_genesis):
                raise EvidenceRejected("governance role genesis differs from pinned trust root")
            if digest(archive.read("genesis-v132.json")) != independent_genesis_digest:
                raise EvidenceRejected("governance role genesis pin mismatch")
            return [archive.read(f"governance/{i:06d}.json")
                    for i in range(1, trusted_transition_count + 1)]
    except (OSError, KeyError, ValueError, RuntimeError, EOFError,
            zipfile.BadZipFile) as exc:
        raise EvidenceRejected("governance transition source missing from ZIP") from exc


def verify_role_binding(raw: bytes, independently_pinned_role_digest: str,
                        v132_zip: bytes, v132_verification_args: dict,
                        original_source_descriptors: list[dict],
                        independently_trusted_genesis: dict[str, Ed25519PublicKey],
                        independently_pinned_genesis_digest: str,
                        independently_pinned_transition_head: str,
                        independently_pinned_transition_count: int) -> dict:
    for value in (independently_pinned_role_digest,
                  independently_pinned_genesis_digest,
                  independently_pinned_transition_head):
        check_hex(value)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_ROLE_BYTES
            or digest(raw) != independently_pinned_role_digest):
        raise EvidenceRejected("historical role certificate not independently pinned")
    doc = strictly_parse(raw, ROLE_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical role certificate")
    if (type(v132_verification_args) is not dict
            or "raw" in v132_verification_args
            or type(original_source_descriptors) is not list
            or type(doc["source_index"]) is not int
            or not 0 <= doc["source_index"] < len(original_source_descriptors)):
        raise EvidenceRejected("untrusted role source arguments or index")
    # Require the supplied descriptors be exactly those reverified by the inner
    # portable history verifier, not a second attacker-selected source graph.
    try:
        nested = v132_verification_args["inner_v131_verification_args"]
        if nested["original_source_descriptors"] != original_source_descriptors:
            raise EvidenceRejected("historical role source graph differs from verified source")
    except (KeyError, TypeError) as exc:
        raise EvidenceRejected("missing independently sourced historic proof graph") from exc
    if (v132_verification_args.get("checkpoint_sequence") != doc["epoch_sequence"]
            or v132_verification_args.get("independently_trusted_genesis") !=
                independently_trusted_genesis
            or v132_verification_args.get("independently_pinned_genesis_digest") !=
                independently_pinned_genesis_digest
            or v132_verification_args.get("independently_pinned_transition_head") !=
                independently_pinned_transition_head
            or v132_verification_args.get("independently_pinned_transition_count") !=
                independently_pinned_transition_count):
        raise EvidenceRejected("role epoch or governance roots differ from approved evidence")
    verified = verify_governance_bundle(v132_zip, **v132_verification_args)
    if verified["authorization"] != "DENY":
        raise EvidenceRejected("historical bundle no longer deny-only")
    transitions = _bundle_transitions(
        v132_zip, independently_trusted_genesis,
        independently_pinned_transition_count, independently_pinned_genesis_digest)
    current = verify_timeline(
        transitions, independently_trusted_genesis,
        independently_pinned_genesis_digest,
        independently_pinned_transition_head,
        independently_pinned_transition_count, doc["epoch_sequence"])
    identity = doc["proof_key_id"]
    checkpoint_hash, key = _proof(original_source_descriptors[doc["source_index"]],
                                  doc["source_index"], doc["source_role"], identity)
    signatures = doc["signatures"]
    if type(signatures) is not dict or len(signatures) != 2:
        raise EvidenceRejected("two historical role governor signatures mandatory")
    approved = {}
    for signer in signatures:
        if type(signer) is not str or signer not in current["active_keys"]:
            raise EvidenceRejected("revoked or unauthorized role governor")
        approved[signer] = current["active_keys"][signer]
    body = _body(verified["v132_digest"],
                 independently_pinned_genesis_digest,
                 independently_pinned_transition_head,
                 doc["epoch_sequence"], doc["source_index"],
                 doc["source_role"], checkpoint_hash, public_id(key), approved)
    if {k: v for k, v in doc.items() if k != "signatures"} != body:
        raise EvidenceRejected("approved proof role not bound to actual historical signer")
    for signer, public_key in approved.items():
        try:
            encoded = signatures[signer]
            if type(encoded) is not str:
                raise ValueError("invalid signature encoding")
            sig = base64.b64decode(encoded, validate=True)
            if len(sig) != 64:
                raise ValueError("invalid role signature length")
            public_key.verify(sig, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged historical proof role authorization") from exc
    return {"status": "VERIFIED_PINNED_GOVERNANCE_TO_PROOF_ROLE",
            "v132_digest": verified["v132_digest"],
            "role_digest": independently_pinned_role_digest,
            "epoch_sequence": doc["epoch_sequence"],
            "source_role": doc["source_role"],
            "proof_key_id": public_id(key),
            "checkpoint_digest": checkpoint_hash,
            "governors": sorted(approved),
            "decision": "HOLD", "authorization": "DENY"}
