"""PALACO Bluetooth v14.8 — dual-witness verified checkpoint-fork incident.

Both complete original v14.6 succession proofs must be independently pinned
and replayed by v14.7 before an incident can be issued. Only the exact
CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS classification qualifies. Two
separately trusted forensic witnesses sign the exact two succession hashes,
independently verified shared predecessor, conflicting successor hashes,
and external genesis/terminal anchors. Reverification always replays both
original signed branches and every nested archival receipt.

This attests to a cryptographic fork in independently supplied evidence;
it does NOT establish malicious intent, physical delivery, external global
publication, authority to revoke or GO-13 release. HOLD/DENY, Draft only.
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
from witness_publication_archive_receipt_checkpoint_lineage_compare_v147 import (
    SIDE_FIELDS, compare_verified_lineages,
)
from witness_publication_archive_receipt_recovery_handoff_succession_v146 import (
    FIELDS as SUCCESSION_FIELDS,
)

VERSION = "PALACO-BT-CI-DUAL-WITNESS-CHECKPOINT-FORK-INCIDENT-V1"
FIELDS = {"version", "nonce", "genesis_head", "genesis_count",
          "genesis_database_digest", "shared_checkpoints",
          "shared_predecessor_head", "shared_predecessor_count",
          "shared_predecessor_database_digest",
          "first_successor_head", "second_successor_head",
          "first_checkpoint_digest", "second_checkpoint_digest",
          "first_succession_digest", "second_succession_digest",
          "first_terminal_head", "second_terminal_head",
          "first_terminal_count", "second_terminal_count",
          "classification", "witness_ids", "decision",
          "authorization", "signatures"}
MAX_INCIDENT_BYTES = 16384


def _witnesses(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str
            or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two distinct independently trusted incident witnesses required")
    return roster


def _incident(first: dict, second: dict) -> dict:
    if (type(first) is not dict or type(second) is not dict
            or set(first) != SIDE_FIELDS or set(second) != SIDE_FIELDS):
        raise EvidenceRejected("complete original verified fork evidence required")
    checked = compare_verified_lineages(first, second)
    if (checked["status"] != "INDEPENDENTLY_REPLAYED_CHECKPOINT_LINEAGE_COMPARISON"
            or checked["classification"] != "CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS"
            or checked["authorization"] != "DENY"
            or checked["decision"] != "HOLD"):
        raise EvidenceRejected("incident forbidden: no independently verified conflicting successors")
    a = strictly_parse(first["raw"], SUCCESSION_FIELDS)
    b = strictly_parse(second["raw"], SUCCESSION_FIELDS)
    shared = checked["shared_checkpoints"]
    if (not shared or shared >= len(a["checkpoints"])
            or shared >= len(b["checkpoints"])
            or a["genesis_head"] != b["genesis_head"]
            or a["genesis_count"] != b["genesis_count"]
            or a["genesis_database_digest"] != b["genesis_database_digest"]):
        raise EvidenceRejected("no shared independently verified exact predecessor")
    x = a["checkpoints"][shared]
    y = b["checkpoints"][shared]
    for key in ("prior_head", "prior_count", "prior_database_digest"):
        if x[key] != y[key]:
            raise EvidenceRejected("incident branches lack exact common predecessor")
    if x["next_head"] == y["next_head"]:
        raise EvidenceRejected("same next checkpoint cannot establish fork")
    return {
        "genesis_head": a["genesis_head"],
        "genesis_count": a["genesis_count"],
        "genesis_database_digest": a["genesis_database_digest"],
        "shared_checkpoints": shared,
        "shared_predecessor_head": x["prior_head"],
        "shared_predecessor_count": x["prior_count"],
        "shared_predecessor_database_digest": x["prior_database_digest"],
        "first_successor_head": x["next_head"],
        "second_successor_head": y["next_head"],
        "first_checkpoint_digest": x["checkpoint_digest"],
        "second_checkpoint_digest": y["checkpoint_digest"],
        "first_succession_digest": checked["first_succession_digest"],
        "second_succession_digest": checked["second_succession_digest"],
        "first_terminal_head": a["terminal_head"],
        "second_terminal_head": b["terminal_head"],
        "first_terminal_count": a["terminal_count"],
        "second_terminal_count": b["terminal_count"],
        "classification": checked["classification"],
    }


def _body(first: dict, second: dict, nonce: str,
          witnesses: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    _witnesses(witnesses)
    return {"version": VERSION, "nonce": nonce, **_incident(first, second),
            "witness_ids": sorted(witnesses),
            "decision": "HOLD", "authorization": "DENY"}


def create_incident(first: dict, second: dict, nonce: str,
                    witnesses: tuple[Ed25519PrivateKey,
                                     Ed25519PrivateKey]) -> bytes:
    if type(witnesses) is not tuple or len(witnesses) != 2:
        raise EvidenceRejected("two independent incident issuers required")
    roster = {public_id(key.public_key()): key.public_key() for key in witnesses}
    body = _body(first, second, nonce, roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in witnesses}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_INCIDENT_BYTES:
        raise EvidenceRejected("verified fork incident too large")
    return raw


def verify_incident(raw: bytes, independent_incident_digest: str,
                    first: dict, second: dict, nonce: str,
                    independently_trusted_witnesses: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_incident_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_INCIDENT_BYTES
            or digest(raw) != independent_incident_digest):
        raise EvidenceRejected("incident not independently SHA-256 pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical checkpoint fork incident")
    body = _body(first, second, nonce, independently_trusted_witnesses)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("incident describes different verified historical branches")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independently_trusted_witnesses):
        raise EvidenceRejected("signed fork incident lacks independent quorum")
    for identity, key in independently_trusted_witnesses.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text forensic witness signature")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64
                    or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical incident signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged independent fork incident witness") from exc
    return {"status": "VERIFIED_PINNED_DUAL_WITNESS_CHECKPOINT_FORK_INCIDENT",
            "incident_digest": independent_incident_digest,
            "shared_checkpoints": body["shared_checkpoints"],
            "shared_predecessor_head": body["shared_predecessor_head"],
            "first_successor_head": body["first_successor_head"],
            "second_successor_head": body["second_successor_head"],
            "classification": body["classification"],
            "decision": "HOLD", "authorization": "DENY"}
