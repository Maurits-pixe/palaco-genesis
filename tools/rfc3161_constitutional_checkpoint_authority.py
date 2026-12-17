#!/usr/bin/env python3
"""PALACO v6.0 — opt-in co-located quarantine fence and signed roster succession."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_publication_v59",
    Path(__file__).with_name("rfc3161_checkpoint_publication_incidents.py"))
evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence)
checkpoint = evidence.checkpoint
journal, remote, registry = checkpoint.journal, evidence.remote, evidence.registry
ROSTER_DOMAIN = b"PALACO-CONSTITUTIONAL-ARCHIVE-ROSTER-V6.0\x00"
TRANSITION_DOMAIN = b"PALACO-CONSTITUTIONAL-ROSTER-SUCCESSION-V6.0\x00"
MAX_MEMBERS = 32
# No mutable freeze flag: an append-only, verified incident is the source.
# SQL triggers are installed in the same transaction as the first incident.
FENCES = {
    "constitutional_retrieval_fence": """CREATE TRIGGER constitutional_retrieval_fence
        BEFORE INSERT ON retrieval_events
        WHEN EXISTS (SELECT 1 FROM checkpoint_evidence
            WHERE json_extract(CAST(raw AS TEXT), '$.kind') = 'split-view')
        BEGIN SELECT RAISE(ABORT, 'constitutional quarantine'); END""",
    "constitutional_publication_fence": """CREATE TRIGGER constitutional_publication_fence
        BEFORE INSERT ON checkpoint_evidence
        WHEN json_extract(CAST(NEW.raw AS TEXT), '$.kind') <> 'split-view'
        AND EXISTS (SELECT 1 FROM checkpoint_evidence
            WHERE json_extract(CAST(raw AS TEXT), '$.kind') = 'split-view')
        BEGIN SELECT RAISE(ABORT, 'constitutional quarantine'); END""",
}


def _deny(reason, **fields):
    return {**evidence._deny(reason), "constitutional_quarantine_valid": False,
            "roster_succession_valid": False, "cross_writer_fence_installed": False,
            **fields}


def _fences(conn, install=False):
    for name, sql in FENCES.items():
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
                           (name,)).fetchone()
        if row is None and install:
            conn.execute(sql)
        elif row is None or row[0] != sql:
            raise ValueError("missing or changed constitutional fence")


def _incident(primary, competing, heads_a, heads_b):
    pairs = [(evidence._envelope(primary), primary, heads_a),
             (evidence._envelope(competing), competing, heads_b)]
    pairs.sort(key=lambda x: x[0]["digest"])
    index = min(p[1]["count"] for p in pairs)
    if any(p[1]["count"]-index > evidence.MAX_SUFFIX for p in pairs):
        raise ValueError("fork proof exceeds budget")
    ancestors = [p[2][index] for p in pairs]
    if ancestors[0] == ancestors[1]:
        raise ValueError("no proven fork")
    event = {"kind": "split-view", "views": [p[0] for p in pairs],
             "comparison_index": index, "heads": ancestors,
             "suffixes": [evidence._suffix(p[1], index, ancestor)
                          for p, ancestor in zip(pairs, ancestors)]}
    evidence._fork(event)
    return event


def enforce_constitutional_quarantine(path, evidence_head, evidence_count,
                                      primary_inputs, competing_inputs):
    """Atomically append verified conflict and install a whole-file write fence.

    The primary retrieval journal must be in this file. The competing journal
    must be separate. No runtime database migration or connection is implicit.
    """
    conn = None
    try:
        primary, competing = copy.deepcopy(primary_inputs), copy.deepcopy(competing_inputs)
        if not Path(path).exists() or not Path(path).samefile(primary["path"]):
            return _deny("primary-journal-not-co-located")
        evidence._separate(path, competing["path"])
        left, heads_a = checkpoint._verify(**primary)
        right, heads_b = checkpoint._verify(**competing)
        if not (left["retrieval_checkpoint_valid"] and right["retrieval_checkpoint_valid"]):
            return _deny("unverified-competing-checkpoints")
        event = _incident(primary, competing, heads_a, heads_b)
        # Schema bootstrap is separate from the atomic freeze. A failure can
        # leave empty evidence schema, but cannot leave a partial freeze.
        conn = evidence._open(path, True)
        journal._scan(conn, primary["head"], primary["count"])
        state = evidence._scan(conn, evidence_head, evidence_count)
        evidence._apply(event, *state)
        raw = registry._canonical(event)
        if evidence_count >= evidence.MAX_EVENTS or not 1 <= len(raw) <= evidence.MAX_BYTES:
            return _deny("constitutional-evidence-capacity-exceeded")
        _fences(conn, install=True)
        terminal = evidence._hash(evidence_head, evidence_count+1, raw)
        conn.execute("INSERT INTO checkpoint_evidence VALUES (?, ?, ?, ?)",
                     (evidence_count+1, evidence_head, raw, terminal))
        conn.execute("COMMIT")
        return _deny("constitutional-quarantine-recorded-hold",
                     constitutional_quarantine_valid=True, cross_writer_fence_installed=True,
                     split_view_detected=True, split_view_incident_recorded=True,
                     evidence_journal_valid=True, evidence_head_sha256=terminal,
                     evidence_event_count=evidence_count+1,
                     frozen_journal_ids=sorted(state[3]))
    except evidence.ERRORS:
        return _deny("constitutional-quarantine-denied")
    finally:
        if conn is not None:
            conn.close()


def audit_constitutional_quarantine(path, evidence_head, evidence_count,
                                    retrieval_head, retrieval_count):
    """Read both anchors and the exact installed fences from one snapshot."""
    conn = None
    try:
        conn = evidence._open(path, False)
        journal._scan(conn, retrieval_head, retrieval_count)
        _, _, _, frozen = evidence._scan(conn, evidence_head, evidence_count)
        _fences(conn)
        if not frozen:
            return _deny("no-verified-quarantine-incident")
        return _deny("constitutional-fence-audited-hold",
                     constitutional_quarantine_valid=True, cross_writer_fence_installed=True,
                     evidence_journal_valid=True, retrieval_journal_valid=True,
                     frozen_journal_ids=sorted(frozen))
    except evidence.ERRORS:
        return _deny("constitutional-fence-audit-denied")
    finally:
        if conn is not None:
            conn.close()


def _validate_roster(roster):
    if (type(roster) is not dict or set(roster) != {"revision", "previous_sha256", "members", "revoked"}
            or type(roster["revision"]) is not int or not 1 <= roster["revision"] <= 1000000
            or not remote._hex(roster["previous_sha256"])
            or type(roster["members"]) is not dict or not 2 <= len(roster["members"]) <= MAX_MEMBERS
            or type(roster["revoked"]) is not list
            or any(type(x) is not str for x in roster["revoked"])
            or roster["revoked"] != sorted(set(roster["revoked"]))
            or not set(roster["revoked"]).issubset(roster["members"])):
        raise ValueError("invalid historical roster")
    keys, orgs = set(), set()
    for sid, member in roster["members"].items():
        if (type(sid) is not str or not registry.ID.fullmatch(sid)
                or type(member) is not dict or set(member) != {"key", "organization"}
                or not remote._hex(member["key"]) or member["key"] in keys
                or type(member["organization"]) is not str
                or not registry.ID.fullmatch(member["organization"])
                or member["organization"] in orgs):
            raise ValueError("invalid historical member")
        keys.add(member["key"])
        orgs.add(member["organization"])
    if len(roster["members"]) - len(roster["revoked"]) < 2:
        raise ValueError("insufficient active witnesses")


def _transition(old_pin, new_pin, old_revision, new_revision, nonce):
    return {"schema_version": "6.0.0", "previous_roster_sha256": old_pin,
            "successor_roster_sha256": new_pin, "previous_revision": old_revision,
            "successor_revision": new_revision, "challenge_nonce_sha256": nonce}


def _roster_quorum(roster, signatures, raw):
    if type(signatures) is not dict or not 2 <= len(signatures) <= 8:
        raise ValueError("invalid transition quorum")
    subset = {"keys": {sid: roster["members"][sid]["key"] for sid in signatures},
              "organizations": {sid: roster["members"][sid]["organization"] for sid in signatures},
              "revoked": roster["revoked"]}
    evidence._quorum(subset, signatures, TRANSITION_DOMAIN, raw)


def verify_historical_archive_roster_succession(previous, successor, previous_pin,
        successor_pin, challenge, old_signatures, new_signatures):
    """Review one independently pinned transition; no root promotion or publication."""
    try:
        previous, successor, old_signatures, new_signatures = copy.deepcopy(
            (previous, successor, old_signatures, new_signatures))
        _validate_roster(previous)
        _validate_roster(successor)
        if (not all(remote._hex(x) for x in (previous_pin, successor_pin, challenge))
                or remote._digest(ROSTER_DOMAIN, previous) != previous_pin
                or remote._digest(ROSTER_DOMAIN, successor) != successor_pin
                or successor["previous_sha256"] != previous_pin
                or successor["revision"] != previous["revision"]+1
                or not set(previous["revoked"]).issubset(successor["revoked"])
                or any(successor["members"].get(sid) != member
                       for sid, member in previous["members"].items())
                or (successor["members"] == previous["members"]
                    and successor["revoked"] == previous["revoked"])):
            return _deny("invalid-or-rollback-roster-transition")
        raw = registry._canonical(_transition(previous_pin, successor_pin,
            previous["revision"], successor["revision"], challenge))
        _roster_quorum(previous, old_signatures, raw)
        _roster_quorum(successor, new_signatures, raw)
        return _deny("roster-succession-reviewed-no-root-promotion",
                     roster_succession_valid=True, successor_roster_sha256=successor_pin,
                     successor_revision=successor["revision"],
                     transition_sha256=hashlib.sha256(TRANSITION_DOMAIN + raw).hexdigest())
    except evidence.ERRORS:
        return _deny("invalid-roster-transition-signature-or-policy")
