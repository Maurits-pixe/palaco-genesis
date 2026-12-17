"""PALACO Bluetooth v11.4: separately signed inspection checkpoints and roster succession.

This is a fail-closed, offline reference. Trust keys, the expected roster revision,
the prior checkpoint digest and the current checkpoint digest MUST be independently
pinned outside the supplied documents. Dual governance signatures bind roster
rotation, but do not grant any release authority.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_custody_journal_v113 import inspect as inspect_journal

ROSTER_VERSION = "PALACO-BT-CI-CUSTODY-ROSTER-TRANSITION-V1"
CHECKPOINT_VERSION = "PALACO-BT-CI-CUSTODY-CHECKPOINT-V1"
ROSTER_FIELDS = {"version", "revision", "previous_roster_digest", "old_roster_digest",
                 "new_roster_digest", "retired", "added", "previous_governor",
                 "new_governor", "decision", "authorization",
                 "previous_signature", "successor_signature"}
CHECKPOINT_FIELDS = {"version", "cycles", "journal_head", "archive_head",
                     "root_sha256", "roster_revision", "roster_digest",
                     "previous_checkpoint_digest", "witness_id", "decision",
                     "authorization", "signature"}


def roster_digest(custodians: dict[str, Ed25519PublicKey]) -> str:
    if (type(custodians) is not dict or len(custodians) < 2
            or len(custodians) > 32):
        raise EvidenceRejected("roster must contain 2..32 independently trusted keys")
    for identity, key in custodians.items():
        check_hex(identity)
        if public_id(key) != identity:
            raise EvidenceRejected("invalid roster key binding")
    return digest(serialize(sorted(custodians)))


def _signed_body(body: dict, key: Ed25519PrivateKey, signature_name: str) -> dict:
    return {**body, signature_name: base64.b64encode(
        key.sign(serialize(body))).decode("ascii")}


def _verify_signature(key: Ed25519PublicKey, encoded: object, payload: bytes) -> None:
    try:
        if type(encoded) is not str:
            raise ValueError("signature type")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 64:
            raise ValueError("signature size")
        key.verify(raw, payload)
    except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
        raise EvidenceRejected("invalid independent Ed25519 signature") from exc


def create_transition(revision: int, previous_roster_digest: str,
                      old_roster: dict[str, Ed25519PublicKey],
                      new_roster: dict[str, Ed25519PublicKey],
                      old_governor: Ed25519PrivateKey,
                      new_governor: Ed25519PrivateKey) -> bytes:
    if type(revision) is not int or revision < 2 or revision > 10000:
        raise EvidenceRejected("roster revision invalid")
    check_hex(previous_roster_digest)
    old_hash, new_hash = roster_digest(old_roster), roster_digest(new_roster)
    if previous_roster_digest != old_hash or old_hash == new_hash:
        raise EvidenceRejected("missing old-roster binding or unchanged roster")
    old_ids, new_ids = set(old_roster), set(new_roster)
    if public_id(old_governor.public_key()) == public_id(new_governor.public_key()):
        raise EvidenceRejected("distinct governor rotation required")
    body = {"version": ROSTER_VERSION, "revision": revision,
            "previous_roster_digest": previous_roster_digest,
            "old_roster_digest": old_hash, "new_roster_digest": new_hash,
            "retired": sorted(old_ids - new_ids), "added": sorted(new_ids - old_ids),
            "previous_governor": public_id(old_governor.public_key()),
            "new_governor": public_id(new_governor.public_key()),
            "decision": "HOLD", "authorization": "DENY"}
    raw = serialize({**body,
                     "previous_signature": base64.b64encode(
                         old_governor.sign(serialize(body))).decode("ascii"),
                     "successor_signature": base64.b64encode(
                         new_governor.sign(serialize(body))).decode("ascii")})
    return raw


def verify_transition(raw: bytes, expected_revision: int,
                      pinned_previous_roster_digest: str,
                      old_roster: dict[str, Ed25519PublicKey],
                      new_roster: dict[str, Ed25519PublicKey],
                      independently_trusted_old_governor: Ed25519PublicKey,
                      independently_approved_new_governor: Ed25519PublicKey,
                      independently_pinned_transition_digest: str) -> dict:
    if type(raw) is not bytes:
        raise EvidenceRejected("transition must be raw bytes")
    check_hex(independently_pinned_transition_digest)
    if digest(raw) != independently_pinned_transition_digest:
        raise EvidenceRejected("untrusted or rolled-back roster transition")
    doc = strictly_parse(raw, ROSTER_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical roster transition")
    old_hash, new_hash = roster_digest(old_roster), roster_digest(new_roster)
    if (type(expected_revision) is not int or expected_revision < 2
            or type(doc["revision"]) is not int
            or doc["revision"] != expected_revision
            or doc["version"] != ROSTER_VERSION
            or doc["previous_roster_digest"] != pinned_previous_roster_digest
            or doc["old_roster_digest"] != old_hash
            or doc["new_roster_digest"] != new_hash
            or old_hash != pinned_previous_roster_digest
            or old_hash == new_hash
            or doc["retired"] != sorted(set(old_roster) - set(new_roster))
            or doc["added"] != sorted(set(new_roster) - set(old_roster))
            or doc["previous_governor"] != public_id(independently_trusted_old_governor)
            or doc["new_governor"] != public_id(independently_approved_new_governor)
            or doc["previous_governor"] == doc["new_governor"]
            or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
        raise EvidenceRejected("unapproved custody roster succession or rollback")
    body = {k: v for k, v in doc.items()
            if k not in {"previous_signature", "successor_signature"}}
    _verify_signature(independently_trusted_old_governor, doc["previous_signature"],
                      serialize(body))
    _verify_signature(independently_approved_new_governor, doc["successor_signature"],
                      serialize(body))
    return {"revision": expected_revision, "roster_digest": new_hash,
            "decision": "HOLD", "authorization": "DENY"}


def _checkpoint_body(cycles: int, journal_head: str, archive_head: str,
                     root_sha256: str, roster_revision: int,
                     roster_hash: str, previous_checkpoint_digest: str,
                     witness: Ed25519PublicKey) -> dict:
    for value in (journal_head, archive_head, root_sha256, roster_hash,
                  previous_checkpoint_digest):
        check_hex(value)
    if (type(cycles) is not int or not 0 <= cycles <= 10000
            or type(roster_revision) is not int
            or not 1 <= roster_revision <= 10000):
        raise EvidenceRejected("invalid checkpoint counter")
    return {"version": CHECKPOINT_VERSION, "cycles": cycles,
            "journal_head": journal_head, "archive_head": archive_head,
            "root_sha256": root_sha256, "roster_revision": roster_revision,
            "roster_digest": roster_hash,
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "witness_id": public_id(witness),
            "decision": "HOLD", "authorization": "DENY"}


def create_checkpoint(journal: Path, archive: Path,
                      independent_journal_head: str, independent_archive_head: str,
                      exporter: Ed25519PublicKey,
                      recipients: dict[str, Ed25519PublicKey],
                      custodians: dict[str, Ed25519PublicKey],
                      roster_revision: int, previous_checkpoint_digest: str,
                      witness: Ed25519PrivateKey) -> bytes:
    checked = inspect_journal(journal, independent_journal_head, archive,
                              independent_archive_head, exporter, recipients, custodians)
    body = _checkpoint_body(checked["cycles"], checked["latest_digest"],
                            independent_archive_head, checked["root_sha256"],
                            roster_revision, roster_digest(custodians),
                            previous_checkpoint_digest, witness.public_key())
    return serialize(_signed_body(body, witness, "signature"))


def verify_checkpoint(raw: bytes, journal: Path, archive: Path,
                      independent_journal_head: str, independent_archive_head: str,
                      exporter: Ed25519PublicKey,
                      recipients: dict[str, Ed25519PublicKey],
                      custodians: dict[str, Ed25519PublicKey],
                      expected_roster_revision: int,
                      independently_pinned_previous_checkpoint_digest: str,
                      independently_pinned_current_checkpoint_digest: str,
                      independently_trusted_witness: Ed25519PublicKey) -> dict:
    if type(raw) is not bytes:
        raise EvidenceRejected("checkpoint must be raw bytes")
    check_hex(independently_pinned_current_checkpoint_digest)
    if digest(raw) != independently_pinned_current_checkpoint_digest:
        raise EvidenceRejected("checkpoint rollback or substitution")
    doc = strictly_parse(raw, CHECKPOINT_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical checkpoint")
    checked = inspect_journal(journal, independent_journal_head, archive,
                              independent_archive_head, exporter, recipients, custodians,
                              expected_cycles=doc["cycles"])
    expected = _checkpoint_body(checked["cycles"], checked["latest_digest"],
                                independent_archive_head, checked["root_sha256"],
                                expected_roster_revision, roster_digest(custodians),
                                independently_pinned_previous_checkpoint_digest,
                                independently_trusted_witness)
    body = {k: v for k, v in doc.items() if k != "signature"}
    if body != expected:
        raise EvidenceRejected("checkpoint history, predecessor, roster or policy changed")
    _verify_signature(independently_trusted_witness, doc["signature"], serialize(body))
    return {"status": "VERIFIED_PINNED_INSPECTION_CHECKPOINT",
            "cycles": checked["cycles"], "latest_digest": independent_journal_head,
            "roster_revision": expected_roster_revision,
            "decision": "HOLD", "authorization": "DENY"}
