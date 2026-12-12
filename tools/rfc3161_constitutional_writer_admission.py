#!/usr/bin/env python3
"""PALACO v6.1 — opt-in, signed writer admission for a managed evidence database."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "constitutional_authority_v60",
    Path(__file__).with_name("rfc3161_constitutional_checkpoint_authority.py"))
authority = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(authority)
evidence, registry, remote = authority.evidence, authority.registry, authority.remote
DOMAIN = b"PALACO-CONSTITUTIONAL-WRITER-ADMISSION-V6.1\x00"
MAX_ROSTERS = 32
MAX_TRUST_BYTES = 65536
TABLES = {
    "writer_trust": """CREATE TABLE writer_trust(revision INTEGER PRIMARY KEY,
        raw BLOB NOT NULL, pin TEXT NOT NULL UNIQUE)""",
    "writer_admission": """CREATE TABLE writer_admission(seq INTEGER PRIMARY KEY,
        raw BLOB NOT NULL, signature TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE)""",
}
GATES = {}
for table in ("writer_trust", "writer_admission", "checkpoint_evidence"):
    name = "v61_" + table + "_insert"
    GATES[name] = (f"CREATE TRIGGER {name} BEFORE INSERT ON {table} "
                   "WHEN palaco_v61_admitted() IS NOT 1 "
                   "BEGIN SELECT RAISE(ABORT, 'writer admission required'); END")
    for operation in ("UPDATE", "DELETE"):
        name = "v61_" + table + "_" + operation.lower()
        GATES[name] = (f"CREATE TRIGGER {name} BEFORE {operation} ON {table} "
                       "BEGIN SELECT RAISE(ABORT, 'immutable managed evidence'); END")


def _deny(reason, **fields):
    return {**authority._deny(reason), "writer_registry_valid": False,
            "writer_admission_recorded": False, "trust_transition_recorded": False,
            **fields}


def _gate(conn, install=False):
    for name, sql in GATES.items():
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
                           (name,)).fetchone()
        if row is None and install:
            conn.execute(sql)
        elif row is None or row[0] != sql:
            raise ValueError("missing or changed writer gate")


def _pin(roster):
    return remote._digest(authority.ROSTER_DOMAIN, roster)


def _canonical(raw, limit):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        raise ValueError("unbounded record")
    value = json.loads(raw.decode("utf-8"))
    if registry._canonical(value) != raw or type(value) is not dict:
        raise ValueError("noncanonical record")
    return value


def _open(path, write):
    # No schema initialization on ordinary admission or audit.
    conn = sqlite3.connect(Path(path).resolve().as_uri() + ("?mode=rw" if write else "?mode=ro"),
                           uri=True, isolation_level=None, timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        _gate(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def enroll_empty_evidence_database(path, genesis_roster, expected_genesis_pin):
    """Explicit local enrollment only. Refuses existing evidence or retrieval data."""
    conn = None
    try:
        roster = copy.deepcopy(genesis_roster)
        authority._validate_roster(roster)
        if (roster["revision"] != 1 or roster["previous_sha256"] != "0"*64
                or _pin(roster) != expected_genesis_pin):
            return _deny("invalid-externally-anchored-genesis")
        conn = evidence._open(path, True)
        if (conn.execute("SELECT COUNT(*) FROM checkpoint_evidence").fetchone()[0]
                or conn.execute("SELECT name FROM sqlite_master WHERE name IN "
                   "('retrieval_events','writer_trust','writer_admission')").fetchone()):
            return _deny("nonempty-or-already-enrolled-database")
        for sql in TABLES.values():
            conn.execute(sql)
        _gate(conn, install=True)
        conn.create_function("palaco_v61_admitted", 0, lambda: 1)
        raw = registry._canonical({"roster": roster})
        conn.execute("INSERT INTO writer_trust VALUES (1,?,?)", (raw, expected_genesis_pin))
        conn.execute("COMMIT")
        return _deny("writer-registry-enrolled-hold", writer_registry_valid=True,
                     trust_revision=1, trust_roster_sha256=expected_genesis_pin)
    except evidence.ERRORS:
        return _deny("writer-registry-enrollment-denied")
    finally:
        if conn is not None:
            conn.close()


def _history(conn, genesis_pin, current_pin, revision):
    if (not remote._hex(genesis_pin) or not remote._hex(current_pin)
            or type(revision) is not int or not 1 <= revision <= MAX_ROSTERS):
        raise ValueError("invalid external trust anchors")
    rosters, used, previous = {}, set(), None
    for rev, raw, pin in conn.execute(
            "SELECT revision, CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END, pin "
            "FROM writer_trust ORDER BY revision"):
        if rev != len(rosters)+1 or rev > MAX_ROSTERS:
            raise ValueError("trust revision discontinuity")
        event = _canonical(raw, MAX_TRUST_BYTES)
        roster = event["roster"]
        authority._validate_roster(roster)
        if roster["revision"] != rev or _pin(roster) != pin:
            raise ValueError("trust digest mismatch")
        if rev == 1:
            if (set(event) != {"roster"} or pin != genesis_pin
                    or roster["previous_sha256"] != "0"*64):
                raise ValueError("genesis trust mismatch")
        else:
            if set(event) != {"roster", "challenge", "old_signatures", "new_signatures"}:
                raise ValueError("invalid trust transition")
            nonce = event["challenge"]
            if nonce in used or not authority.verify_historical_archive_roster_succession(
                    previous, roster, _pin(previous), pin, nonce, event["old_signatures"],
                    event["new_signatures"])["roster_succession_valid"]:
                raise ValueError("invalid historical trust transition")
            used.add(nonce)
        rosters[rev], previous = roster, roster
    if len(rosters) != revision or _pin(previous) != current_pin:
        raise ValueError("external trust terminal mismatch")
    return rosters, used


def _claim(writer, nonce, genesis_pin, trust_pin, revision, head, count, event):
    raw = registry._canonical(event)
    return {"schema_version": "6.1.0", "writer_id": writer, "nonce": nonce,
            "genesis_roster_sha256": genesis_pin, "trust_roster_sha256": trust_pin,
            "trust_revision": revision, "prior_evidence_sha256": head,
            "prior_evidence_count": count, "event_sha256": hashlib.sha256(raw).hexdigest(),
            "operation": event["kind"]}


def _signature(claim, signature, roster):
    sid = claim["writer_id"]
    if (type(sid) is not str or sid not in roster["members"] or sid in roster["revoked"]
            or not remote._hex(claim["nonce"]) or type(signature) is not str
            or not registry.HEX128.fullmatch(signature)):
        raise ValueError("unregistered or revoked writer")
    remote.Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(roster["members"][sid]["key"])).verify(
            bytes.fromhex(signature), DOMAIN + registry._canonical(claim))


def _scan(conn, genesis_pin, trust_pin, revision, head, count):
    rosters, used = _history(conn, genesis_pin, trust_pin, revision)
    state = evidence._scan(conn, head, count)
    previous_revision, actual = 1, 0
    for seq, prev, event_raw, admission_raw, sig, nonce in conn.execute(
            "SELECT e.seq,e.previous,e.raw,a.raw,a.signature,a.nonce "
            "FROM checkpoint_evidence e LEFT JOIN writer_admission a ON a.seq=e.seq ORDER BY e.seq"):
        actual += 1
        claim = _canonical(admission_raw, 4096)
        rev = claim["trust_revision"]
        if type(rev) is not int or not previous_revision <= rev <= revision:
            raise ValueError("historical writer revision rollback")
        event = _canonical(event_raw, evidence.MAX_BYTES)
        expected = _claim(claim["writer_id"], nonce, genesis_pin, _pin(rosters[rev]),
                          rev, prev, seq-1, event)
        if claim != expected or nonce in used:
            raise ValueError("admission binding or nonce mismatch")
        _signature(claim, sig, rosters[rev])
        used.add(nonce)
        previous_revision = rev
    if actual != count or conn.execute("SELECT COUNT(*) FROM writer_admission").fetchone()[0] != count:
        raise ValueError("missing or orphaned admission")
    return rosters[revision], used, state


def audit_managed_writer_registry(path, genesis_pin, trust_pin, revision, head, count):
    conn = None
    try:
        conn = _open(path, False)
        roster, used, state = _scan(conn, genesis_pin, trust_pin, revision, head, count)
        return _deny("managed-writer-history-audited-hold", writer_registry_valid=True,
                     evidence_journal_valid=True, trust_revision=revision,
                     trust_roster_sha256=trust_pin, evidence_head_sha256=head,
                     evidence_event_count=count, consumed_writer_nonce_count=len(used),
                     frozen_journal_ids=sorted(state[3]),
                     active_writer_count=len(roster["members"])-len(roster["revoked"]))
    except evidence.ERRORS:
        return _deny("managed-writer-audit-denied")
    finally:
        if conn is not None:
            conn.close()


def record_writer_roster_transition(path, genesis_pin, trust_pin, revision, head, count,
                                    successor, successor_pin, challenge, old_signatures,
                                    new_signatures):
    conn = None
    try:
        successor, old_signatures, new_signatures = copy.deepcopy(
            (successor, old_signatures, new_signatures))
        conn = _open(path, True)
        current, used, state = _scan(conn, genesis_pin, trust_pin, revision, head, count)
        if (state[3] or revision >= MAX_ROSTERS or challenge in used
                or not authority.verify_historical_archive_roster_succession(
                    current, successor, trust_pin, successor_pin, challenge,
                    old_signatures, new_signatures)["roster_succession_valid"]):
            return _deny("writer-roster-transition-denied")
        raw = registry._canonical({"roster": successor, "challenge": challenge,
            "old_signatures": old_signatures, "new_signatures": new_signatures})
        if len(raw) > MAX_TRUST_BYTES:
            return _deny("writer-trust-capacity-exceeded")
        conn.create_function("palaco_v61_admitted", 0, lambda: 1)
        conn.execute("INSERT INTO writer_trust VALUES (?,?,?)", (revision+1, raw, successor_pin))
        conn.execute("COMMIT")
        return _deny("writer-roster-transition-recorded-hold", writer_registry_valid=True,
                     trust_transition_recorded=True, trust_revision=revision+1,
                     trust_roster_sha256=successor_pin)
    except evidence.ERRORS:
        return _deny("writer-roster-transition-denied")
    finally:
        if conn is not None:
            conn.close()


def _append(path, genesis_pin, trust_pin, revision, head, count, event, writer, nonce, signature):
    conn = None
    try:
        conn = _open(path, True)
        roster, used, state = _scan(conn, genesis_pin, trust_pin, revision, head, count)
        if nonce in used or (state[3] and event["kind"] != "split-view"):
            return _deny("quarantine-or-writer-nonce-replay")
        claim = _claim(writer, nonce, genesis_pin, trust_pin, revision, head, count, event)
        _signature(claim, signature, roster)
        evidence._apply(event, *state)
        raw, statement = registry._canonical(event), registry._canonical(claim)
        if count >= evidence.MAX_EVENTS or not 1 <= len(raw) <= evidence.MAX_BYTES:
            return _deny("managed-evidence-capacity-exceeded")
        terminal = evidence._hash(head, count+1, raw)
        conn.create_function("palaco_v61_admitted", 0, lambda: 1)
        conn.execute("INSERT INTO writer_admission VALUES (?,?,?,?)",
                     (count+1, statement, signature, nonce))
        conn.execute("INSERT INTO checkpoint_evidence VALUES (?,?,?,?)",
                     (count+1, head, raw, terminal))
        conn.execute("COMMIT")
        return _deny("signed-writer-admitted-local-evidence-only", writer_registry_valid=True,
                     writer_admission_recorded=True, evidence_journal_valid=True,
                     publication_receipts_recorded=event["kind"] == "publication",
                     split_view_incident_recorded=event["kind"] == "split-view",
                     evidence_head_sha256=terminal, evidence_event_count=count+1)
    except evidence.ERRORS:
        return _deny("managed-writer-admission-denied")
    finally:
        if conn is not None:
            conn.close()


def publication_event(path, checkpoint_inputs, archive_keys, archive_organizations,
                      revoked_archives, expected_archive_pin, publication_nonce, archive_signatures):
    """Construct fully checked v5.9 publication evidence, not a network publication."""
    args = copy.deepcopy(checkpoint_inputs)
    evidence._separate(path, args["path"])
    if not evidence.checkpoint.verify_retrieval_journal_checkpoint(**args)["retrieval_checkpoint_valid"]:
        raise ValueError("unverified checkpoint")
    if type(revoked_archives) not in (set, frozenset):
        raise ValueError("invalid revocations")
    return {"kind": "publication", "checkpoint": evidence._envelope(args),
            "archive_roster": authority.checkpoint._roster(copy.deepcopy(archive_keys),
                copy.deepcopy(archive_organizations), revoked_archives),
            "archive_pin": expected_archive_pin, "publication_nonce": publication_nonce,
            "archive_signatures": copy.deepcopy(archive_signatures)}


def record_managed_publication(path, genesis_pin, trust_pin, revision, head, count,
                               writer, nonce, signature, checkpoint_inputs, archive_keys,
                               archive_organizations, revoked_archives, expected_archive_pin,
                               publication_nonce, archive_signatures):
    try:
        event = publication_event(path, checkpoint_inputs, archive_keys, archive_organizations,
            revoked_archives, expected_archive_pin, publication_nonce, archive_signatures)
        return _append(path, genesis_pin, trust_pin, revision, head, count, event, writer, nonce, signature)
    except evidence.ERRORS:
        return _deny("invalid-managed-publication")


def incident_event(path, left_inputs, right_inputs):
    left, right = copy.deepcopy(left_inputs), copy.deepcopy(right_inputs)
    evidence._separate(path, left["path"])
    evidence._separate(path, right["path"])
    a, ha = authority.checkpoint._verify(**left)
    b, hb = authority.checkpoint._verify(**right)
    if not a["retrieval_checkpoint_valid"] or not b["retrieval_checkpoint_valid"]:
        raise ValueError("unverified incident")
    return authority._incident(left, right, ha, hb)


def record_managed_incident(path, genesis_pin, trust_pin, revision, head, count,
                            writer, nonce, signature, left_inputs, right_inputs):
    try:
        event = incident_event(path, left_inputs, right_inputs)
        return _append(path, genesis_pin, trust_pin, revision, head, count, event, writer, nonce, signature)
    except evidence.ERRORS:
        return _deny("invalid-managed-incident")
