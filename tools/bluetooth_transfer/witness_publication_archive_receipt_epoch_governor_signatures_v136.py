"""PALACO Bluetooth v13.6: actual dual-governor signatures on v12.4 forks.

A v13.5 full signed-participation proof is prerequisite. The precise v12.4
checkpoint format is then reverified for BOTH competing transition claims
under original separately trusted before/after source snapshots. A bounded,
two-governor signed, independently pinned manifest binds *each* real old/new
Ed25519 signature digest to its source, claim digest and original key role.

This does not assume these separate v12.4 governance keys belong to the
v13.2 governing roster, nor does it claim checkpoint witnesses or auditors
whose original signature formats have not been independently parsed.
GO-13 HOLD/DENY. No remote trust activation or production rollout.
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
from witness_publication_archive_receipt_actual_signatures_v135 import (
    verify_participation, _signature_bytes,
)
from witness_publication_archive_receipt_role_coverage_v134 import _governance_roster_at_epoch
from witness_publication_archive_receipt_epoch_transition_v124 import (
    FIELDS as TRANSITION_FIELDS, verify_checkpoint as verify_transition,
)

VERSION = "PALACO-BT-CI-ACTUAL-DUAL-GOVERNOR-TRANSITION-SIGNATURES-V1"
FIELDS = {"version", "v132_digest", "participation_digest",
          "source_index", "archive_checkpoint_digest", "transitions",
          "governor_ids", "decision", "authorization", "signatures"}
MAX_BYTES = 16384
ROLES = ("old_governor", "new_governor")


def _actual_transitions(source: dict, index: int) -> list[dict]:
    if (type(index) is not int or index < 0 or index >= 10000
            or type(source) is not dict or type(source.get("checkpoint")) is not bytes
            or type(source.get("conflicts")) is not list
            or not 1 <= len(source["conflicts"]) <= 64):
        raise EvidenceRejected("historical signed conflict source missing")
    entries = []
    for conflict_index, conflict in enumerate(source["conflicts"], 1):
        if (type(conflict) is not dict
                or type(conflict.get("claim_a")) is not bytes
                or type(conflict.get("claim_b")) is not bytes
                or conflict["claim_a"] == conflict["claim_b"]):
            raise EvidenceRejected("two distinct originally signed epoch claims required")
        for claim in ("a", "b"):
            raw = conflict["claim_" + claim]
            evidence = conflict.get("source_" + claim)
            if type(evidence) is not dict or evidence.get("checkpoint") != raw:
                raise EvidenceRejected("original transition evidence substituted")
            document = strictly_parse(raw, TRANSITION_FIELDS)
            if serialize(document) != raw:
                raise EvidenceRejected("noncanonical old/new governor checkpoint")
            checked = verify_transition(
                raw, evidence["prior_journal"], evidence["next_journal"],
                evidence["prior_head"], evidence["next_head"],
                evidence["prior_registry"], evidence["next_registry"],
                evidence["prior_epochs"], evidence["next_epochs"],
                evidence["prior_sources"], evidence["next_sources"],
                evidence["nonce"], evidence["old_governor"],
                evidence["new_governor"], digest(raw))
            if checked["authorization"] != "DENY":
                raise EvidenceRejected("unsigned or authorized external epoch transition")
            for role in ROLES:
                key = evidence[role]
                identity = document[role]
                if (not isinstance(key, Ed25519PublicKey)
                        or public_id(key) != identity):
                    raise EvidenceRejected("historic governor key substitution")
                sig = _signature_bytes(document[
                    "old_signature" if role == "old_governor" else "new_signature"])
                entries.append({
                    "conflict_index": conflict_index,
                    "claim": claim, "claim_digest": digest(raw),
                    "role": role, "key_id": identity,
                    "signature_digest": digest(sig),
                })
    return sorted(entries, key=lambda x: (
        x["conflict_index"], x["claim"], x["role"]))


def _body(source: dict, index: int, v132_digest: str,
          participation_digest: str,
          governors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(v132_digest)
    check_hex(participation_digest)
    if (type(governors) is not dict or len(governors) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or public_id(key) != identity
                   for identity, key in governors.items())):
        raise EvidenceRejected("two separate trusted governors mandatory")
    return {"version": VERSION, "v132_digest": v132_digest,
            "participation_digest": participation_digest,
            "source_index": index,
            "archive_checkpoint_digest": digest(source["checkpoint"]),
            "transitions": _actual_transitions(source, index),
            "governor_ids": sorted(governors),
            "decision": "HOLD", "authorization": "DENY"}


def create_attestation(source: dict, index: int, v132_digest: str,
                       participation_digest: str,
                       governors: tuple[Ed25519PrivateKey,
                                        Ed25519PrivateKey]) -> bytes:
    if type(governors) is not tuple or len(governors) != 2:
        raise EvidenceRejected("two actual-signature attestation governors required")
    trusted = {public_id(k.public_key()): k.public_key() for k in governors}
    if len(trusted) != 2:
        raise EvidenceRejected("duplicate attestation governor")
    body = _body(source, index, v132_digest, participation_digest, trusted)
    signed = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in governors}
    raw = serialize({**body, "signatures": signed})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("old/new governor participation manifest oversized")
    return raw


def verify_attestation(raw: bytes, independent_attestation_digest: str,
                       participation: bytes, independent_participation_digest: str,
                       participation_verification_args: dict,
                       v132_zip: bytes, v132_verification_args: dict,
                       original_source_descriptors: list[dict],
                       trusted_genesis: dict[str, Ed25519PublicKey],
                       pinned_genesis_digest: str,
                       pinned_transition_head: str,
                       pinned_transition_count: int) -> dict:
    check_hex(independent_attestation_digest)
    check_hex(independent_participation_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BYTES
            or digest(raw) != independent_attestation_digest):
        raise EvidenceRejected("dual-governor proof not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical old/new governor signature attestation")
    if (type(participation_verification_args) is not dict
            or "raw" in participation_verification_args
            or "independent_participation_digest" in participation_verification_args
            or "v132_zip" in participation_verification_args
            or "original_source_descriptors" in participation_verification_args
            or participation_verification_args.get("v132_verification_args") !=
                v132_verification_args
            or type(original_source_descriptors) is not list):
        raise EvidenceRejected("nested historical participation source mismatch")
    prior = verify_participation(
        participation, independent_participation_digest,
        v132_zip=v132_zip, original_source_descriptors=original_source_descriptors,
        **participation_verification_args)
    index = prior["source_index"]
    if (type(doc["source_index"]) is not int or doc["source_index"] != index
            or not 0 <= index < len(original_source_descriptors)
            or v132_verification_args.get("checkpoint_sequence") != index + 1):
        raise EvidenceRejected("v12.4 transition source does not match historical epoch")
    current = _governance_roster_at_epoch(
        v132_zip, trusted_genesis, pinned_genesis_digest,
        pinned_transition_head, pinned_transition_count, index + 1)
    signatures = doc["signatures"]
    if type(signatures) is not dict or len(signatures) != 2:
        raise EvidenceRejected("governance attestation quorum missing")
    approved = {}
    for identity in signatures:
        if type(identity) is not str or identity not in current:
            raise EvidenceRejected("revoked or unauthorized attestation governor")
        approved[identity] = current[identity]
    expected = _body(
        original_source_descriptors[index], index,
        digest(v132_zip), independent_participation_digest, approved)
    if {key: value for key, value in doc.items() if key != "signatures"} != expected:
        raise EvidenceRejected("historical signed governor participation changed")
    for identity, key in approved.items():
        try:
            key.verify(_signature_bytes(signatures[identity]), serialize(expected))
        except InvalidSignature as exc:
            raise EvidenceRejected("forged double-governor participation signature") from exc
    return {"status": "VERIFIED_PINNED_ACTUAL_EPOCH_GOVERNOR_SIGNATURES",
            "source_index": index, "transitions": len(expected["transitions"]),
            "governor_signatures": len(expected["transitions"]),
            "attestation_digest": independent_attestation_digest,
            "participation_digest": independent_participation_digest,
            "decision": "HOLD", "authorization": "DENY"}
