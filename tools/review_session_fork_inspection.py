#!/usr/bin/env python3
"""V1.9: read-only independent detection of competing session-ledger successors.

No canonical fork is selected. Every decision is review-only and HOLD.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_session_succession_evidence_v18",
    Path(__file__).with_name("review_session_succession_evidence.py"))
evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence)


def _out(reason, valid=False, conflict=False, **other):
    return evidence.succession.ledger._out(
        fork_review_valid=valid, conflicting_successors=conflict,
        reason=reason, **other)


def inspect_competing_review_session_successors(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin):
    """Independently verify two successor claims against one authenticated base.

    Two identical claims are not two independent witnesses. Different valid
    extensions indicate a conflict, not a basis for choosing either branch.
    """
    try:
        # Distinct filesystem identities are necessary, not sufficient, for
        # independent custody. Reject aliases before reading candidates.
        paths = [evidence.succession.ledger._path(x).resolve()
                 for x in (predecessor_db, candidate_a_db, candidate_b_db)]
        if len(set(paths)) != 3:
            return _out("distinct-predecessor-and-successor-files-required")
    except (ValueError, OSError, TypeError):
        return _out("invalid-session-fork-snapshot-path")

    first = evidence.verify_pinned_review_session_succession_evidence(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_a_db, candidate_a_head, candidate_a_count,
        candidate_a_evidence, candidate_a_evidence_pin)
    if not first["succession_evidence_valid"]:
        return _out("candidate-a-" + first["reason"])
    second = evidence.verify_pinned_review_session_succession_evidence(
        predecessor_db, predecessor_head, predecessor_count,
        candidate_b_db, candidate_b_head, candidate_b_count,
        candidate_b_evidence, candidate_b_evidence_pin)
    if not second["succession_evidence_valid"]:
        return _out("candidate-b-" + second["reason"])

    # Same head and count represent identical verified histories (assuming
    # cryptographic collision resistance), NOT two independent witnesses.
    if candidate_a_head == candidate_b_head and candidate_a_count == candidate_b_count:
        return _out("duplicate-successor-claim-not-independent",
                    valid=True, conflict=False,
                    successor_head_hash=candidate_a_head,
                    successor_count=candidate_a_count)
    return _out("competing-valid-session-successors-quarantined",
                valid=True, conflict=True,
                candidate_a_head_hash=candidate_a_head,
                candidate_b_head_hash=candidate_b_head,
                candidate_a_count=candidate_a_count,
                candidate_b_count=candidate_b_count)
