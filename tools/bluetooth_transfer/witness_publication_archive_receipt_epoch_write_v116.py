"""PALACO Bluetooth v11.6: guarded epoch-aware inspection journal append.

Existing cycles are independently replayed under their historical trusted
custodian rosters while an SQLite BEGIN IMMEDIATE write lock is held. A new
cycle may use only the separately approved next registry/epoch, which must be
an exact append-only successor of the previously pinned registry.

The independent historical journal head and both registry pins are caller
supplied. Local SQLite commit cannot atomically advance external anchors;
callers MUST externally coordinate and pin the new head or quarantine the
result on interruption. No trust activation or authority to release data.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_custody_v112 import (
    inventory, verify as verify_custody,
)
from witness_publication_archive_receipt_custody_journal_v113 import (
    VERSION as EVENT_VERSION, MAX_CYCLES, MAX_EVENT_BYTES, connect,
)
from witness_publication_archive_receipt_epochs_v115 import (
    _registry, inspect_epochs,
)

def append_epoch(journal: Path, archive: Path, challenge: str, cycle: int,
                 independently_pinned_prior_head: str,
                 independently_pinned_archive_head: str,
                 prior_epochs: list[dict], proposed_epochs: list[dict],
                 independently_pinned_prior_registry: str,
                 independently_approved_next_registry: str,
                 receipts: list[bytes], exporter: Ed25519PublicKey,
                 recipients: dict[str, Ed25519PublicKey]) -> dict:
    for value in (challenge, independently_pinned_prior_head,
                  independently_pinned_archive_head,
                  independently_pinned_prior_registry,
                  independently_approved_next_registry):
        check_hex(value)
    if type(cycle) is not int or not 1 <= cycle <= MAX_CYCLES:
        raise EvidenceRejected("invalid bounded next inspection cycle")
    prior_descriptors, prior_digest = _registry(prior_epochs, cycle - 1)
    next_descriptors, next_digest = _registry(proposed_epochs, cycle)
    if (prior_digest != independently_pinned_prior_registry
            or next_digest != independently_approved_next_registry
            or next_descriptors[:len(prior_descriptors)] != prior_descriptors
            or len(next_descriptors) not in (len(prior_descriptors),
                                              len(prior_descriptors) + 1)):
        raise EvidenceRejected("unapproved, rewritten or rolled-back epoch registry")
    if len(next_descriptors) == len(prior_descriptors) + 1:
        if next_descriptors[-1]["start_cycle"] != cycle:
            raise EvidenceRejected("new epoch must begin exactly at first new cycle")
    else:
        if next_descriptors[-1]["start_cycle"] > cycle:
            raise EvidenceRejected("new inspection has no active custody epoch")
    current_epoch = proposed_epochs[-1]
    if (type(receipts) is not list or len(receipts) != 2
            or not all(type(raw) is bytes for raw in receipts)):
        raise EvidenceRejected("exactly two signed custody receipts required")
    # Verify both signatures against the newly approved effective roster.
    verify_custody(archive, receipts, challenge, independently_pinned_archive_head,
                   exporter, recipients, current_epoch["custodians"])
    root, _ = inventory(archive)
    with closing(connect(journal)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            # This second read connection sees a stable snapshot because this
            # connection holds the writer lock for the entire check-and-insert.
            previous = inspect_epochs(
                journal, archive, independently_pinned_prior_head,
                independently_pinned_archive_head,
                independently_pinned_prior_registry, cycle - 1,
                prior_epochs, exporter, recipients)
            if previous["cycles"] != cycle - 1:
                raise EvidenceRejected("inspection head no longer at expected cycle")
            event = {"version": EVENT_VERSION, "cycle": cycle,
                     "previous_digest": independently_pinned_prior_head,
                     "challenge": challenge, "root_sha256": root,
                     "history_head": independently_pinned_archive_head,
                     "receipts_b64": [base64.b64encode(raw).decode("ascii")
                                      for raw in receipts],
                     "decision": "HOLD", "authorization": "DENY"}
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("inspection event exceeds maximum bytes")
            new_head = digest(raw)
            con.execute("INSERT INTO custody_inspection_cycles VALUES (?,?,?,?,?,?)",
                        (cycle, challenge, root,
                         independently_pinned_prior_head, new_head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting epoch-aware write") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"cycles": cycle, "latest_digest": new_head,
            "epoch_registry_digest": next_digest,
            "status": "LOCAL_COMMIT_REQUIRES_INDEPENDENT_ANCHOR_ADVANCE",
            "decision": "HOLD", "authorization": "DENY"}
