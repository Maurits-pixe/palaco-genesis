"""PALACO Bluetooth v12.7 — deny-only dual-custodian conflict archive checkpoints.

A checkpoint binds a fully independently replayed v12.6 conflict journal,
its externally pinned head and count, and the preceding checkpoint digest.
Two separately trusted Ed25519 custodians sign exactly the same canonical
body. Neither a checkpoint nor any calculated digest constitutes an external
pin or proves off-device physical custody. GO-13 HOLD/DENY. No deployment.
"""
from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_split_view_journal_v126 import (
    inspect as inspect_conflicts,
)

VERSION = "PALACO-BT-CI-SPLIT-VIEW-CONFLICT-ARCHIVE-CHECKPOINT-V1"
FIELDS = {"version", "nonce", "sequence", "journal_head",
          "previous_checkpoint_digest", "custodian_ids",
          "decision", "authorization", "signatures"}
MAX_BYTES = 8192


def _body(nonce: str, sequence: int, journal_head: str,
          previous_checkpoint_digest: str,
          custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(nonce)
    check_hex(journal_head)
    check_hex(previous_checkpoint_digest)
    if (type(sequence) is not int or not 1 <= sequence <= 10000
            or type(custodians) is not dict or len(custodians) != 2
            or any(type(identity) is not str
                   or not isinstance(key, Ed25519PublicKey)
                   or public_id(key) != identity
                   for identity, key in custodians.items())):
        raise EvidenceRejected("invalid independent conflict checkpoint custodians")
    return {"version": VERSION, "nonce": nonce, "sequence": sequence,
            "journal_head": journal_head,
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def create_checkpoint(journal: Path, independently_pinned_journal_head: str,
                      independently_pinned_count: int,
                      independently_sourced_conflicts: list[dict],
                      independently_pinned_prior_checkpoint: str,
                      nonce: str, custodians: tuple[Ed25519PrivateKey,
                                                   Ed25519PrivateKey]) -> bytes:
    if type(custodians) is not tuple or len(custodians) != 2:
        raise EvidenceRejected("exactly two independent custody signers required")
    roster = {public_id(key.public_key()): key.public_key() for key in custodians}
    if len(roster) != 2:
        raise EvidenceRejected("duplicated conflict checkpoint custodian")
    result = inspect_conflicts(
        journal, independently_pinned_journal_head,
        independently_pinned_count, independently_sourced_conflicts)
    body = _body(nonce, result["entries"], result["latest_digest"],
                 independently_pinned_prior_checkpoint, roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in custodians}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("signed conflict checkpoint oversized")
    return raw


def verify_checkpoint(raw: bytes, journal: Path,
                      independently_pinned_journal_head: str,
                      independently_pinned_count: int,
                      independently_sourced_conflicts: list[dict],
                      independently_pinned_prior_checkpoint: str,
                      independently_pinned_current_checkpoint: str,
                      nonce: str,
                      independently_trusted_custodians: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independently_pinned_current_checkpoint)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BYTES
            or digest(raw) != independently_pinned_current_checkpoint):
        raise EvidenceRejected("conflict checkpoint missing or externally unpinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical checkpoint")
    checked = inspect_conflicts(
        journal, independently_pinned_journal_head,
        independently_pinned_count, independently_sourced_conflicts)
    body = _body(nonce, checked["entries"], checked["latest_digest"],
                 independently_pinned_prior_checkpoint,
                 independently_trusted_custodians)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("conflict checkpoint differs from historical evidence")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independently_trusted_custodians):
        raise EvidenceRejected("missing or duplicate conflict checkpoint signatures")
    for identity, key in independently_trusted_custodians.items():
        try:
            if type(signatures[identity]) is not str:
                raise ValueError("invalid signature representation")
            signature = base64.b64decode(signatures[identity], validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature length")
            key.verify(signature, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("conflict checkpoint signature rejected") from exc
    return {"status": "VERIFIED_PINNED_CONFLICT_ARCHIVE_CHECKPOINT",
            "sequence": checked["entries"],
            "journal_head": checked["latest_digest"],
            "checkpoint_digest": independently_pinned_current_checkpoint,
            "decision": "HOLD", "authorization": "DENY"}


def compare_independently_verified_claims(
        first: dict, second: dict,
        first_prior_checkpoint: str, second_prior_checkpoint: str) -> dict:
    """Compare already verified return values, not raw untrusted checkpoint JSON."""
    for value in (first_prior_checkpoint, second_prior_checkpoint):
        check_hex(value)
    required = {"status", "sequence", "journal_head", "checkpoint_digest",
                "decision", "authorization"}
    for record in (first, second):
        if (type(record) is not dict or set(record) != required
                or record["status"] != "VERIFIED_PINNED_CONFLICT_ARCHIVE_CHECKPOINT"
                or record["decision"] != "HOLD" or record["authorization"] != "DENY"
                or type(record["sequence"]) is not int):
            raise EvidenceRejected("unverified conflict archive claim")
        for field in ("journal_head", "checkpoint_digest"):
            check_hex(record[field])
    if (first_prior_checkpoint != second_prior_checkpoint
            or first["sequence"] != second["sequence"]):
        raise EvidenceRejected("archive claims do not share predecessor and sequence")
    classification = ("CONFLICTING_VERIFIED_ARCHIVE_HEADS"
                      if first["journal_head"] != second["journal_head"]
                      else "MATCHING_VERIFIED_ARCHIVE_HEADS")
    return {"classification": classification,
            "decision": "HOLD", "authorization": "DENY"}
