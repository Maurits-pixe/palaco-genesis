"""PALACO Bluetooth v12.4: deny-only witnessed witness-epoch transition checkpoint.

An old and an independently approved new governor jointly sign a verified
one-checkpoint epoch change. Both separately pinned historical *before* and
*after* succession snapshots are independently replayed; the new journal must
extend the pinned previous head by exactly one event. Signed transition is not
proof that an external pin was durably advanced. GO-13 HOLD/DENY only.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_checkpoint_witness_epochs_v122 import (
    _registry, inspect_epochs,
)
from witness_publication_archive_receipt_checkpoint_succession_v121 import connect

VERSION = "PALACO-BT-CI-RECOVERY-WITNESS-EPOCH-TRANSITION-CHECKPOINT-V1"
FIELDS = {"version", "nonce", "prior_sequence", "next_sequence",
          "prior_head", "next_head", "prior_registry", "next_registry",
          "previous_checkpoint", "next_checkpoint", "transition_digest",
          "old_governor", "new_governor", "decision", "authorization",
          "old_signature", "new_signature"}
MAX_BYTES = 8192


def _check_snapshots(prior_journal: Path, next_journal: Path,
                     prior_head: str, next_head: str,
                     prior_registry: str, next_registry: str,
                     prior_epochs: list[dict], next_epochs: list[dict],
                     prior_sources: list[dict], next_sources: list[dict]) -> dict:
    for value in (prior_head, next_head, prior_registry, next_registry):
        check_hex(value)
    if (type(prior_sources) is not list or type(next_sources) is not list
            or len(prior_sources) < 1 or len(next_sources) != len(prior_sources) + 1):
        raise EvidenceRejected("exactly one new checkpoint required")
    old_count, new_count = len(prior_sources), len(next_sources)
    old_desc, old_hash = _registry(prior_epochs, old_count)
    new_desc, new_hash = _registry(next_epochs, new_count)
    if (old_hash != prior_registry or new_hash != next_registry
            or len(new_desc) != len(old_desc) + 1
            or new_desc[:len(old_desc)] != old_desc
            or new_desc[-1]["start_sequence"] != new_count
            or next_sources[:old_count] != prior_sources):
        raise EvidenceRejected("unauthorized witness epoch change or historical source substitution")
    old = inspect_epochs(prior_journal, prior_head, prior_registry,
                         old_count, prior_epochs, prior_sources)
    new = inspect_epochs(next_journal, next_head, next_registry,
                         new_count, next_epochs, next_sources)
    # Check the immutable next-event predecessor against the original pinned head.
    with closing(connect(next_journal)) as con:
        con.execute("BEGIN")
        before = con.execute(
            "SELECT event_digest,checkpoint_digest FROM checkpoint_succession "
            "WHERE sequence=?", (old_count,)).fetchone()
        after = con.execute(
            "SELECT payload,event_digest FROM checkpoint_succession "
            "WHERE sequence=?", (new_count,)).fetchone()
        con.execute("COMMIT")
    if before is None or after is None or before[0] != prior_head:
        raise EvidenceRejected("new journal does not extend the prior pinned event")
    from witness_publication_archive_receipt_checkpoint_succession_v121 import FIELDS as EVENT_FIELDS
    event = strictly_parse(after[0], EVENT_FIELDS)
    if (serialize(event) != after[0] or event["previous_digest"] != prior_head
            or event["previous_checkpoint_digest"] != before[1]
            or event["checkpoint_digest"] != new["latest_checkpoint"]
            or digest(after[0]) != next_head or after[1] != next_head
            or old["latest_checkpoint"] != before[1]):
        raise EvidenceRejected("conflicting next checkpoint or split-view successor")
    return {"prior_sequence": old_count, "next_sequence": new_count,
            "prior_head": prior_head, "next_head": next_head,
            "prior_registry": prior_registry, "next_registry": next_registry,
            "previous_checkpoint": old["latest_checkpoint"],
            "next_checkpoint": new["latest_checkpoint"],
            "transition_digest": new_desc[-1]["transition_digest"]}


def _body(snapshots: dict, nonce: str,
          old_governor: Ed25519PublicKey,
          new_governor: Ed25519PublicKey) -> dict:
    check_hex(nonce)
    if public_id(old_governor) == public_id(new_governor):
        raise EvidenceRejected("two distinct governor identities required")
    return {"version": VERSION, "nonce": nonce, **snapshots,
            "old_governor": public_id(old_governor),
            "new_governor": public_id(new_governor),
            "decision": "HOLD", "authorization": "DENY"}


def _sign(key: Ed25519PrivateKey, data: bytes) -> str:
    return base64.b64encode(key.sign(data)).decode("ascii")


def _verify(key: Ed25519PublicKey, encoded: object, data: bytes) -> None:
    try:
        if type(encoded) is not str:
            raise ValueError("not a signature")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 64:
            raise ValueError("wrong signature size")
        key.verify(raw, data)
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("governor transition signature rejected") from exc


def create_checkpoint(prior_journal: Path, next_journal: Path,
                      prior_head: str, next_head: str,
                      prior_registry: str, next_registry: str,
                      prior_epochs: list[dict], next_epochs: list[dict],
                      prior_sources: list[dict], next_sources: list[dict],
                      nonce: str, old_governor: Ed25519PrivateKey,
                      new_governor: Ed25519PrivateKey) -> bytes:
    snapshots = _check_snapshots(
        prior_journal, next_journal, prior_head, next_head,
        prior_registry, next_registry, prior_epochs, next_epochs,
        prior_sources, next_sources)
    old_pub = old_governor.public_key()
    new_pub = new_governor.public_key()
    if (public_id(old_pub) != public_id(next_epochs[-1]["old_governor"])
            or public_id(new_pub) != public_id(next_epochs[-1]["new_governor"])):
        raise EvidenceRejected("checkpoint governor not bound to approved transition")
    body = _body(snapshots, nonce, old_pub, new_pub)
    raw = serialize({**body, "old_signature": _sign(old_governor, serialize(body)),
                     "new_signature": _sign(new_governor, serialize(body))})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("oversized transition checkpoint")
    return raw


def verify_checkpoint(raw: bytes, prior_journal: Path, next_journal: Path,
                      prior_head: str, next_head: str,
                      prior_registry: str, next_registry: str,
                      prior_epochs: list[dict], next_epochs: list[dict],
                      prior_sources: list[dict], next_sources: list[dict],
                      nonce: str,
                      independently_trusted_old_governor: Ed25519PublicKey,
                      independently_approved_new_governor: Ed25519PublicKey,
                      independently_pinned_checkpoint_digest: str) -> dict:
    check_hex(independently_pinned_checkpoint_digest)
    if type(raw) is not bytes or len(raw) > MAX_BYTES or digest(raw) != independently_pinned_checkpoint_digest:
        raise EvidenceRejected("transition checkpoint missing or externally unpinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical transition checkpoint")
    snapshots = _check_snapshots(
        prior_journal, next_journal, prior_head, next_head,
        prior_registry, next_registry, prior_epochs, next_epochs,
        prior_sources, next_sources)
    if (public_id(independently_trusted_old_governor) !=
            public_id(next_epochs[-1]["old_governor"])
            or public_id(independently_approved_new_governor) !=
            public_id(next_epochs[-1]["new_governor"])):
        raise EvidenceRejected("externally approved governor roster mismatch")
    expected = _body(snapshots, nonce, independently_trusted_old_governor,
                     independently_approved_new_governor)
    supplied = {k: v for k, v in doc.items() if k not in ("old_signature", "new_signature")}
    if supplied != expected:
        raise EvidenceRejected("transition checkpoint diverges from original evidence")
    _verify(independently_trusted_old_governor, doc["old_signature"], serialize(expected))
    _verify(independently_approved_new_governor, doc["new_signature"], serialize(expected))
    return {"status": "VERIFIED_DENY_ONLY_EPOCH_TRANSITION_CHECKPOINT",
            "next_sequence": snapshots["next_sequence"],
            "next_head": next_head,
            "transition_digest": snapshots["transition_digest"],
            "decision": "HOLD", "authorization": "DENY"}
