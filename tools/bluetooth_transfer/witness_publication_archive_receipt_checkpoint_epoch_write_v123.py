"""PALACO Bluetooth v12.3: transactional checkpoint-witness epoch append.

The original v12.1 history is independently verified with its historical
witness keys while a SQLite BEGIN IMMEDIATE writer lock is held. The caller
must separately pin the prior journal head, count and registry digest, and
independently approve the next expected-count registry digest. New witness
receipts must use exactly the new epoch roster. No authority is inferred from
a locally computed digest. This reference neither changes an off-device pin
nor activates/revokes trust keys. GO-13 HOLD/DENY; no merge/deployment.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_anchor_checkpoint_v120 import FIELDS as CHECKPOINT_FIELDS
from witness_publication_archive_receipt_checkpoint_succession_v121 import (
    MAX_ENTRIES, MAX_EVENT_BYTES, connect, _source, _event, _verify_receipts,
)
from witness_publication_archive_receipt_checkpoint_witness_epochs_v122 import (
    _registry, inspect_epochs,
)


def append_epoch(journal: Path, independently_pinned_prior_head: str,
                 independently_pinned_prior_count: int,
                 previous_epochs: list[dict], next_epochs: list[dict],
                 independently_pinned_prior_registry: str,
                 independently_approved_next_registry: str,
                 independent_prior_sources: list[dict],
                 new_source: dict, new_witness_receipts: list[bytes]) -> dict:
    for value in (independently_pinned_prior_head,
                  independently_pinned_prior_registry,
                  independently_approved_next_registry):
        check_hex(value)
    if (type(independently_pinned_prior_count) is not int
            or not 0 <= independently_pinned_prior_count < MAX_ENTRIES
            or type(independent_prior_sources) is not list
            or len(independent_prior_sources) != independently_pinned_prior_count):
        raise EvidenceRejected("invalid independent previous checkpoint count")
    prior_definitions, prior_hash = _registry(
        previous_epochs, independently_pinned_prior_count)
    successor_count = independently_pinned_prior_count + 1
    successor_definitions, successor_hash = _registry(next_epochs, successor_count)
    if (prior_hash != independently_pinned_prior_registry
            or successor_hash != independently_approved_next_registry
            or successor_definitions[:len(prior_definitions)] != prior_definitions
            or len(successor_definitions) not in (
                len(prior_definitions), len(prior_definitions) + 1)):
        raise EvidenceRejected("unapproved successor witness epoch or stale trust pin")
    if len(successor_definitions) == len(prior_definitions) + 1:
        if successor_definitions[-1]["start_sequence"] != successor_count:
            raise EvidenceRejected("new witness epoch must start at next checkpoint")
    if type(new_source) is not dict:
        raise EvidenceRejected("independent new checkpoint evidence required")
    checkpoint_raw = new_source.get("checkpoint")
    if type(checkpoint_raw) is not bytes:
        raise EvidenceRejected("signed new checkpoint bytes required")
    candidate_hash = digest(checkpoint_raw)
    active_roster = next_epochs[-1]["witnesses"]
    # Verify against the effective approved successor roster, not the historic one.
    _source(new_source, _last_checkpoint(independent_prior_sources), candidate_hash)
    new_checkpoint = strictly_parse(checkpoint_raw, CHECKPOINT_FIELDS)
    attempts = new_checkpoint["sequence"]
    if type(attempts) is not int:
        raise EvidenceRejected("new checkpoint counter invalid")
    with closing(connect(journal)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = inspect_epochs(
                journal, independently_pinned_prior_head,
                independently_pinned_prior_registry,
                independently_pinned_prior_count, previous_epochs,
                independent_prior_sources)
            if (prior["entries"] != independently_pinned_prior_count
                    or attempts <= _previous_attempts(independent_prior_sources)):
                raise EvidenceRejected("non-advancing or conflicting checkpoint")
            prior_checkpoint = prior["latest_checkpoint"]
            _source(new_source, prior_checkpoint, candidate_hash)
            if (independent_prior_sources
                    and new_source["initial_anchor"] !=
                    independent_prior_sources[0]["initial_anchor"]):
                raise EvidenceRejected("checkpoint origin anchor changed")
            if (new_source.get("witnesses") != active_roster):
                raise EvidenceRejected("new source not bound to approved witness roster")
            _verify_receipts(new_witness_receipts, successor_count,
                             independently_pinned_prior_head, candidate_hash,
                             active_roster)
            receipts = [base64.b64encode(raw).decode("ascii")
                        for raw in new_witness_receipts]
            event = _event(successor_count, independently_pinned_prior_head,
                           candidate_hash, prior_checkpoint, attempts, receipts)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("oversized signed succession event")
            next_head = digest(raw)
            con.execute("INSERT INTO checkpoint_succession VALUES (?,?,?,?)",
                        (successor_count, candidate_hash, next_head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting succession append") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"entries": successor_count, "latest_digest": next_head,
            "latest_checkpoint": candidate_hash,
            "epoch_registry_digest": successor_hash,
            "status": "LOCAL_COMMIT_REQUIRES_INDEPENDENT_ANCHOR",
            "decision": "HOLD", "authorization": "DENY"}


def _last_checkpoint(sources: list[dict]) -> str:
    from witness_handoff_lineage_v79 import ZERO
    return digest(sources[-1]["checkpoint"]) if sources else ZERO


def _previous_attempts(sources: list[dict]) -> int:
    if not sources:
        return -1
    return strictly_parse(sources[-1]["checkpoint"], CHECKPOINT_FIELDS)["sequence"]
