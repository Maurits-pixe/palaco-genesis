#!/usr/bin/env python3
"""Independent, externally pinned attestation of two session-ledger snapshots.

Never issues trusted anchors, witness signatures or authorization.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_review_session_succession_v17",
    Path(__file__).with_name("review_session_ledger_succession.py"))
succession = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(succession)

DOMAIN = b"PALACO-REVIEW-SESSION-SUCCESSION-EVIDENCE-V1\x00"
FIELDS = frozenset({
    "schema_version", "previous_head_hash", "previous_session_count",
    "proposed_head_hash", "proposed_session_count", "added_sessions",
})
MAX_EVIDENCE_BYTES = 4096


def _deny(reason):
    return succession.ledger._out(
        succession_evidence_valid=False, reason=reason)


def _canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _expected_record(before_hash, before_count, after_hash, after_count):
    return {
        "schema_version": "1.8.0",
        "previous_head_hash": before_hash,
        "previous_session_count": before_count,
        "proposed_head_hash": after_hash,
        "proposed_session_count": after_count,
        "added_sessions": after_count - before_count,
    }


def local_succession_evidence_commitment(
        previous_head_hash, previous_session_count,
        proposed_head_hash, proposed_session_count):
    """Untrusted local calculation only. NEVER self-issue the verifier pin."""
    record = _expected_record(
        previous_head_hash, previous_session_count,
        proposed_head_hash, proposed_session_count)
    return hashlib.sha256(DOMAIN + _canonical(record)).hexdigest()


def verify_pinned_review_session_succession_evidence(
        previous_db, previous_head_hash, previous_session_count,
        proposed_db, proposed_head_hash, proposed_session_count,
        raw_evidence, independently_authenticated_evidence_sha256):
    """Revalidate both ledgers and exact transition evidence against external pin.

    Caller must authenticate all three pins (both head/count pairs and
    evidence hash) in an independently retained rollback-resistant channel.
    """
    if (type(independently_authenticated_evidence_sha256) is not str
            or not succession.ledger.handoff.HEX.fullmatch(
                independently_authenticated_evidence_sha256)):
        return _deny("missing-independent-succession-evidence-pin")
    if type(raw_evidence) is not bytes or not 1 <= len(raw_evidence) <= MAX_EVIDENCE_BYTES:
        return _deny("invalid-succession-evidence-byte-budget")
    try:
        # Exact byte-level canonical form eliminates duplicate keys, alternate
        # JSON encodings, changed types and additional authority-bearing fields.
        evidence = json.loads(raw_evidence.decode("utf-8"))
        if type(evidence) is not dict or set(evidence) != FIELDS:
            return _deny("invalid-succession-evidence-fields")
        canonical = _canonical(evidence)
        if canonical != raw_evidence:
            return _deny("noncanonical-succession-evidence")
        expected = _expected_record(
            previous_head_hash, previous_session_count,
            proposed_head_hash, proposed_session_count)
        if canonical != _canonical(expected):
            return _deny("succession-evidence-transition-mismatch")
        actual = hashlib.sha256(DOMAIN + canonical).hexdigest()
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        return _deny("invalid-succession-evidence-encoding")
    if actual != independently_authenticated_evidence_sha256:
        return _deny("independent-succession-evidence-pin-mismatch")
    reviewed = succession.verify_review_session_ledger_succession(
        previous_db, previous_head_hash, previous_session_count,
        proposed_db, proposed_head_hash, proposed_session_count)
    if not reviewed["session_succession_valid"]:
        return _deny("ledger-succession-" + reviewed["reason"])
    return succession.ledger._out(
        succession_evidence_valid=True, state="pending-review",
        reason="independently-pinned-succession-evidence-reviewed-not-authorized",
        previous_session_count=previous_session_count,
        session_uses=proposed_session_count,
        added_sessions=proposed_session_count - previous_session_count,
        evidence_sha256=actual, head_hash=proposed_head_hash)
