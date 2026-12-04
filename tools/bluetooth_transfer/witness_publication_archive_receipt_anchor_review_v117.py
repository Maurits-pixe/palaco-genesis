"""PALACO Bluetooth v11.7: signed, deny-only external-anchor divergence review.

A locally committed next inspection is only a CANDIDATE for independently
approved anchor advancement. Verify the complete v11.5 epoch-aware history,
an exact one-event extension of the separately pinned predecessor and the
separately approved next epoch registry. An independent reviewer signs the
result, but no anchor is written, moved or authorized by this module.

No automatic recovery, reconciliation, revocation or production authority.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_custody_journal_v113 import (
    MAX_CYCLES, connect,
)
from witness_publication_archive_receipt_epochs_v115 import (
    _registry, inspect_epochs,
)

VERSION = "PALACO-BT-CI-EXTERNAL-ANCHOR-REVIEW-V1"
FIELDS = {"version", "challenge", "prior_cycles", "prior_head",
          "prior_registry", "next_cycles", "candidate_head",
          "next_registry", "archive_head", "root_sha256", "classification",
          "reviewer_id", "decision", "authorization", "signature"}
MAX_REVIEW_BYTES = 8192
PENDING = "ONE_LOCAL_COMMIT_PENDING_EXTERNAL_ANCHOR"
SYNC = "EXACTLY_PINNED_PRIOR_STATE"


def analyze(journal: Path, archive: Path,
            independently_pinned_prior_head: str, prior_cycles: int,
            independently_pinned_archive_head: str,
            prior_epochs: list[dict], proposed_epochs: list[dict],
            independently_pinned_prior_registry: str,
            independently_approved_next_registry: str,
            exporter: Ed25519PublicKey,
            recipients: dict[str, Ed25519PublicKey]) -> dict:
    for value in (independently_pinned_prior_head, independently_pinned_archive_head,
                  independently_pinned_prior_registry,
                  independently_approved_next_registry):
        check_hex(value)
    if type(prior_cycles) is not int or not 0 <= prior_cycles <= MAX_CYCLES:
        raise EvidenceRejected("invalid independently retained prior cycle count")
    prior_descriptors, prior_hash = _registry(prior_epochs, prior_cycles)
    if prior_hash != independently_pinned_prior_registry:
        raise EvidenceRejected("prior epoch trust pin mismatch")

    # Read a local candidate; never promote the calculated head to authority.
    with closing(connect(journal)) as con:
        con.execute("BEGIN")
        rows = con.execute(
            "SELECT cycle,previous_digest,event_digest,payload "
            "FROM custody_inspection_cycles ORDER BY cycle").fetchall()
        con.execute("COMMIT")
    count = len(rows)
    if count not in (prior_cycles, prior_cycles + 1):
        raise EvidenceRejected("history gap, unexpected advance or rollback")
    if count == 0:
        local_head = ZERO
    else:
        last = rows[-1]
        if (type(last[0]) is not int or last[0] != count
                or type(last[3]) is not bytes
                or digest(last[3]) != last[2]):
            raise EvidenceRejected("noncanonical local head evidence")
        local_head = last[2]
        check_hex(local_head)
    if count == prior_cycles:
        if local_head != independently_pinned_prior_head:
            raise EvidenceRejected("same-length conflict against independently pinned head")
        # Registry commitments also bind the *expected cycle count*.  A
        # projected unchanged epoch therefore has a different hash at N+1
        # even though its actual roster is identical at N.  Reject any
        # projected signer/epoch change before its first local inspection.
        projected, projected_digest = _registry(proposed_epochs, prior_cycles + 1)
        if (projected_digest != independently_approved_next_registry
                or projected != prior_descriptors):
            raise EvidenceRejected("no local write, no new roster epoch may be accepted")
        classification = SYNC
        epochs = prior_epochs
    else:
        last = rows[-1]
        if last[1] != independently_pinned_prior_head:
            raise EvidenceRejected("unexpected predecessor: split view or concurrent edit")
        # A proposed trust policy may ONLY append an epoch on the very next cycle.
        next_descriptors, candidate_registry = _registry(proposed_epochs, count)
        if (candidate_registry != independently_approved_next_registry
                or next_descriptors[:len(prior_descriptors)] != prior_descriptors
                or len(next_descriptors) not in (
                    len(prior_descriptors), len(prior_descriptors) + 1)):
            raise EvidenceRejected("unapproved next epoch registry")
        if (len(next_descriptors) == len(prior_descriptors) + 1
                and next_descriptors[-1]["start_cycle"] != count):
            raise EvidenceRejected("new roster epoch does not begin at candidate cycle")
        classification = PENDING
        epochs = proposed_epochs
    # For no local append, replay precisely the independently pinned prior
    # state, NOT the separately preapproved future N+1 registry commitment.
    effective_registry_pin = (independently_pinned_prior_registry
                              if classification == SYNC
                              else independently_approved_next_registry)
    result = inspect_epochs(
        journal, archive, local_head, independently_pinned_archive_head,
        effective_registry_pin, count, epochs, exporter, recipients)
    # Detect ordinary interleaving between the independently verified replay and
    # the candidate capture. Does not promise a cross-store atomic snapshot.
    with closing(connect(journal)) as con:
        rows_after = con.execute(
            "SELECT cycle,event_digest FROM custody_inspection_cycles "
            "ORDER BY cycle DESC LIMIT 1").fetchone()
        actual_count = con.execute(
            "SELECT COUNT(*) FROM custody_inspection_cycles").fetchone()[0]
    if (actual_count != count
            or (rows_after != (count, local_head) if count
                else rows_after is not None)):
        raise EvidenceRejected("inspection journal changed during review")
    return {"prior_cycles": prior_cycles, "prior_head": independently_pinned_prior_head,
            "prior_registry": independently_pinned_prior_registry,
            "next_cycles": count, "candidate_head": local_head,
            "next_registry": (independently_pinned_prior_registry if classification == SYNC
                              else independently_approved_next_registry),
            "archive_head": independently_pinned_archive_head,
            "root_sha256": _archive_root(archive),
            "classification": classification,
            "decision": "HOLD", "authorization": "DENY"}


def _archive_root(directory: Path) -> str:
    from witness_publication_archive_receipt_custody_v112 import inventory
    return inventory(directory)[0]


def create_review(journal: Path, archive: Path, challenge: str,
                  independently_pinned_prior_head: str, prior_cycles: int,
                  independently_pinned_archive_head: str,
                  prior_epochs: list[dict], proposed_epochs: list[dict],
                  independently_pinned_prior_registry: str,
                  independently_approved_next_registry: str,
                  exporter: Ed25519PublicKey,
                  recipients: dict[str, Ed25519PublicKey],
                  reviewer: Ed25519PrivateKey) -> bytes:
    check_hex(challenge)
    review = analyze(
        journal, archive, independently_pinned_prior_head, prior_cycles,
        independently_pinned_archive_head, prior_epochs, proposed_epochs,
        independently_pinned_prior_registry, independently_approved_next_registry,
        exporter, recipients)
    body = {"version": VERSION, "challenge": challenge,
            **review, "reviewer_id": public_id(reviewer.public_key())}
    raw = serialize({**body, "signature": base64.b64encode(
        reviewer.sign(serialize(body))).decode("ascii")})
    if len(raw) > MAX_REVIEW_BYTES:
        raise EvidenceRejected("oversized signed review evidence")
    return raw


def verify_review(raw: bytes, journal: Path, archive: Path, challenge: str,
                  independently_pinned_prior_head: str, prior_cycles: int,
                  independently_pinned_archive_head: str,
                  prior_epochs: list[dict], proposed_epochs: list[dict],
                  independently_pinned_prior_registry: str,
                  independently_approved_next_registry: str,
                  exporter: Ed25519PublicKey,
                  recipients: dict[str, Ed25519PublicKey],
                  independently_trusted_reviewer: Ed25519PublicKey,
                  independently_pinned_review_digest: str) -> dict:
    check_hex(challenge)
    check_hex(independently_pinned_review_digest)
    if type(raw) is not bytes or len(raw) > MAX_REVIEW_BYTES:
        raise EvidenceRejected("review bytes missing or oversized")
    if digest(raw) != independently_pinned_review_digest:
        raise EvidenceRejected("review evidence replaced or rolled back")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw or doc["version"] != VERSION:
        raise EvidenceRejected("noncanonical review evidence")
    report = analyze(
        journal, archive, independently_pinned_prior_head, prior_cycles,
        independently_pinned_archive_head, prior_epochs, proposed_epochs,
        independently_pinned_prior_registry, independently_approved_next_registry,
        exporter, recipients)
    expected = {"version": VERSION, "challenge": challenge, **report,
                "reviewer_id": public_id(independently_trusted_reviewer)}
    signed = {k: v for k, v in doc.items() if k != "signature"}
    if signed != expected:
        raise EvidenceRejected("signed review conflicts with independently verified state")
    try:
        if type(doc["signature"]) is not str:
            raise ValueError("review signature must be text")
        signature = base64.b64decode(doc["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature length")
        independently_trusted_reviewer.verify(signature, serialize(expected))
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid independent review signature") from exc
    return {"status": "VERIFIED_DENY_ONLY_EXTERNAL_ANCHOR_REVIEW",
            "classification": report["classification"],
            "candidate_head": report["candidate_head"],
            "next_cycles": report["next_cycles"],
            "decision": "HOLD", "authorization": "DENY"}
