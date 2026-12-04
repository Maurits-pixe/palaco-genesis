#!/usr/bin/env python3
"""Read-only, externally pinned comparison of two local review-session ledgers.

This is evidence consistency only: no signature verification, fork consensus,
trusted pin issuance, authorization, write, migration or deployment.
"""
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_sampling_session_ledger_v16",
    Path(__file__).with_name("sampling_handoff_receipt_ledger.py"))
ledger = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ledger)

COLUMNS = [
    ("sequence", "INTEGER"), ("review_session_id", "TEXT"),
    ("session_commitment_sha256", "TEXT"), ("previous_hash", "TEXT"),
    ("event_hash", "TEXT"),
]


def _deny(reason):
    return ledger._out(session_succession_valid=False, reason=reason)


def _snapshot(db, expected_head, expected_count):
    """Read one consistent SQLite snapshot under an explicit read transaction."""
    if (type(expected_head) is not str
            or not ledger.handoff.HEX.fullmatch(expected_head)
            or type(expected_count) is not int
            or not 0 <= expected_count <= ledger.MAX_RECORDS):
        raise ValueError("missing-independent-session-register-pins")
    path = ledger._path(db)
    if not path.is_file():
        raise ValueError("missing-review-session-register")
    # Keep one read transaction open throughout integrity, schema and row reads.
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro",
                         uri=True, timeout=10) as conn:
        conn.execute("BEGIN")
        if conn.execute("PRAGMA integrity_check(1)").fetchone()[0] != "ok":
            raise ValueError("review-session-register-integrity-failed")
        columns = conn.execute("PRAGMA table_info(review_session_uses)").fetchall()
        if [(row[1], row[2]) for row in columns] != COLUMNS:
            raise ValueError("invalid-review-session-register-schema")
        rows = conn.execute("""SELECT sequence,review_session_id,
            session_commitment_sha256,previous_hash,event_hash
            FROM review_session_uses ORDER BY sequence""").fetchall()
        conn.rollback()
    if len(rows) > ledger.MAX_RECORDS:
        raise ValueError("review-session-register-capacity-exceeded")
    previous = ledger.GENESIS
    seen = set()
    for index, row in enumerate(rows, 1):
        sequence, session_id, commitment, link, event_hash = row
        if (type(sequence) is not int or sequence != index
                or session_id in seen or link != previous
                or any(type(v) is not str
                       or not ledger.handoff.HEX.fullmatch(v)
                       for v in (session_id, commitment, link, event_hash))):
            raise ValueError("review-session-register-integrity-failed")
        encoded = json.dumps([sequence, session_id, commitment, link],
                             separators=(",", ":"), allow_nan=False).encode("utf-8")
        if hashlib.sha256(
                ledger.REVIEW_SESSION_LEDGER_DOMAIN + encoded).hexdigest() != event_hash:
            raise ValueError("review-session-register-integrity-failed")
        seen.add(session_id)
        previous = event_hash
    if len(rows) != expected_count or previous != expected_head:
        raise ValueError("review-session-register-independent-pin-mismatch")
    return rows


def verify_review_session_ledger_succession(
        previous_db, previous_head, previous_count,
        proposed_db, proposed_head, proposed_count):
    """Require a strictly extended, unchanged record prefix across two pins.

    Both head/count pairs must come from independently authenticated,
    rollback-resistant custody. A valid local pair does not prove that
    competing forks or other hosts are absent.
    """
    try:
        # A single mutable path cannot serve as two independent snapshots.
        old = ledger._path(previous_db)
        new = ledger._path(proposed_db)
        if old.resolve() == new.resolve():
            return _deny("distinct-review-session-snapshots-required")
        before = _snapshot(old, previous_head, previous_count)
        after = _snapshot(new, proposed_head, proposed_count)
        if len(after) <= len(before):
            return _deny("review-session-succession-not-advancing")
        if after[:len(before)] != before:
            return _deny("review-session-succession-prefix-rewritten")
    except ValueError as exc:
        # Only known verifier-generated reasons are returned here.
        return _deny(str(exc))
    except (sqlite3.Error, OSError, TypeError, UnicodeError):
        return _deny("review-session-succession-inspection-failed")
    return ledger._out(
        session_succession_valid=True, state="pending-review",
        reason="independently-pinned-local-succession-not-custody",
        previous_session_count=len(before), session_uses=len(after),
        added_sessions=len(after) - len(before),
        previous_head_hash=previous_head, head_hash=proposed_head)
