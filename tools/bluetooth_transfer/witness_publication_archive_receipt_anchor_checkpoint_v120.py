"""PALACO Bluetooth v12.0: independently pinned, signed recovery-history checkpoint.

A checkpoint binds ALL v11.9 recovery attempts, their independently verified
historical Ed25519 evidence, the initial and final external-anchor tuples, and
the prior checkpoint digest. Verification replays the source journal against
independently supplied per-attempt evidence, trust keys, physical-readback
claims and the externally retained head. This module NEVER updates external
anchors and does not prove a durable external store.
GO-13 HOLD/DENY. No merge or deployment.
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
from witness_publication_archive_receipt_anchor_journal_v119 import inspect as inspect_history

VERSION = "PALACO-BT-CI-ANCHOR-RECOVERY-HISTORY-CHECKPOINT-V1"
FIELDS = {"version", "sequence", "journal_head", "start_anchor_head",
          "start_registry", "start_cycles", "end_anchor_head",
          "end_registry", "end_cycles", "previous_checkpoint_digest",
          "witness_id", "decision", "authorization", "signature"}
MAX_CHECKPOINT_BYTES = 8192


def _body(result: dict, initial: tuple[str, str, int],
          prior_checkpoint: str, witness: Ed25519PublicKey) -> dict:
    if type(initial) is not tuple or len(initial) != 3:
        raise EvidenceRejected("invalid independent initial anchor tuple")
    initial_head, initial_registry, initial_cycles = initial
    final_head, final_registry, final_cycles = result["last_external_tuple"]
    for field in (initial_head, initial_registry, final_head, final_registry,
                  result["latest_digest"], prior_checkpoint):
        check_hex(field)
    if (type(initial_cycles) is not int or initial_cycles < 0
            or type(final_cycles) is not int
            or final_cycles != initial_cycles + result["attempts"]
            or type(result["attempts"]) is not int
            or not 0 <= result["attempts"] <= 10000):
        raise EvidenceRejected("nonconsecutive checkpoint recovery cycles")
    return {"version": VERSION, "sequence": result["attempts"],
            "journal_head": result["latest_digest"],
            "start_anchor_head": initial_head,
            "start_registry": initial_registry,
            "start_cycles": initial_cycles,
            "end_anchor_head": final_head, "end_registry": final_registry,
            "end_cycles": final_cycles,
            "previous_checkpoint_digest": prior_checkpoint,
            "witness_id": public_id(witness),
            "decision": "HOLD", "authorization": "DENY"}


def create_checkpoint(journal: Path, independently_pinned_journal_head: str,
                      independently_sourced_attempts: list[dict],
                      independently_pinned_initial_anchor: tuple[str, str, int],
                      independently_pinned_previous_checkpoint: str,
                      witness: Ed25519PrivateKey) -> bytes:
    check_hex(independently_pinned_previous_checkpoint)
    checked = inspect_history(journal, independently_pinned_journal_head,
                              independently_sourced_attempts,
                              independently_pinned_initial_anchor)
    body = _body(checked, independently_pinned_initial_anchor,
                 independently_pinned_previous_checkpoint,
                 witness.public_key())
    raw = serialize({**body, "signature": base64.b64encode(
        witness.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_CHECKPOINT_BYTES:
        raise EvidenceRejected("recovery checkpoint too large")
    return raw


def verify_checkpoint(raw: bytes, journal: Path,
                      independently_pinned_journal_head: str,
                      independently_sourced_attempts: list[dict],
                      independently_pinned_initial_anchor: tuple[str, str, int],
                      independently_pinned_previous_checkpoint: str,
                      independently_pinned_current_checkpoint: str,
                      independently_trusted_witness: Ed25519PublicKey) -> dict:
    check_hex(independently_pinned_current_checkpoint)
    check_hex(independently_pinned_previous_checkpoint)
    if type(raw) is not bytes or len(raw) > MAX_CHECKPOINT_BYTES:
        raise EvidenceRejected("recovery checkpoint unavailable or oversized")
    if digest(raw) != independently_pinned_current_checkpoint:
        raise EvidenceRejected("recovery checkpoint rollback or replacement")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical recovery checkpoint")
    checked = inspect_history(journal, independently_pinned_journal_head,
                              independently_sourced_attempts,
                              independently_pinned_initial_anchor)
    expected = _body(checked, independently_pinned_initial_anchor,
                     independently_pinned_previous_checkpoint,
                     independently_trusted_witness)
    body = {key: value for key, value in doc.items() if key != "signature"}
    if body != expected:
        raise EvidenceRejected("checkpoint does not match independently replayed history")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("signature must be text")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature size")
        independently_trusted_witness.verify(signature, serialize(expected))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("recovery checkpoint signature invalid") from exc
    return {"status": "VERIFIED_PINNED_RECOVERY_HISTORY_CHECKPOINT",
            "attempts": checked["attempts"],
            "latest_digest": checked["latest_digest"],
            "last_external_tuple": checked["last_external_tuple"],
            "decision": "HOLD", "authorization": "DENY"}
