#!/usr/bin/env python3
"""PALACO v5.3 — durable, append-only conflict evidence and recovery review.

SQLite WAL/FULL with IMMEDIATE writer transaction, immutable ledger triggers,
externally anchored predecessor/CAS and canonical SHA256 chain. Recovery
requires two independent Ed25519 signatures but NEVER lifts quarantine,
authorizes a trust change, or treats an archive claim as trusted UTC.
"""
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_custody_v52",
    Path(__file__).with_name("rfc3161_egress_publication_custody_freshness.py"))
custody = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(custody)
registry = custody.registry

LEDGER_DOMAIN = b"PALACO-DURABLE-CUSTODY-INCIDENT-LEDGER-V5.3\x00"
RECOVERY_DOMAIN = b"PALACO-INDEPENDENT-INCIDENT-RECOVERY-V5.3\x00"
GENESIS_HASH = "0" * 64
MAX_EVIDENCE_BYTES = 8192
MAX_SIGNERS = 16
RECOVERY_FIELDS = frozenset({
    "schema_version", "incident_entry_sha256", "incident_report_sha256",
    "ledger_sequence", "recovery_checkpoint_sha256",
    "recovery_terminal_publication_sha256", "recovery_publication_count",
    "recovery_challenge_nonce_sha256"})


def _deny(reason):
    return {"incident_ledger_valid": False, "recovery_attestation_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _entry_digest(seq, predecessor, incident_sha256, raw_report):
    record = {
        "schema_version": "5.3.0", "sequence": seq,
        "previous_entry_sha256": predecessor,
        "incident_report_sha256": incident_sha256,
        "incident_report": json.loads(raw_report)}
    return hashlib.sha256(LEDGER_DOMAIN + registry._canonical(record)).hexdigest()


def _connect(path):
    if type(path) is not str or path == ":memory:" or not path:
        raise ValueError("durable-database-path-required")
    p = Path(path)
    if not p.parent.is_dir():
        raise ValueError("incident-ledger-parent-not-found")
    conn = sqlite3.connect(str(p), timeout=5, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("""CREATE TABLE IF NOT EXISTS incident_evidence (
        sequence INTEGER PRIMARY KEY,
        previous_entry_sha256 TEXT NOT NULL,
        incident_report_sha256 TEXT NOT NULL,
        raw_incident_report BLOB NOT NULL,
        entry_sha256 TEXT NOT NULL UNIQUE)""")
    conn.execute("""CREATE TRIGGER IF NOT EXISTS incident_evidence_no_update
        BEFORE UPDATE ON incident_evidence
        BEGIN SELECT RAISE(ABORT, 'immutable incident evidence'); END""")
    conn.execute("""CREATE TRIGGER IF NOT EXISTS incident_evidence_no_delete
        BEFORE DELETE ON incident_evidence
        BEGIN SELECT RAISE(ABORT, 'immutable incident evidence'); END""")
    return conn


def _scan(conn):
    rows = conn.execute("""SELECT sequence, previous_entry_sha256,
        incident_report_sha256, raw_incident_report, entry_sha256
        FROM incident_evidence ORDER BY sequence""").fetchall()
    prior = GENESIS_HASH
    for i, (seq, prev, report_hash, raw, head) in enumerate(rows):
        if (type(seq) is not int or seq != i + 1 or prev != prior
                or type(report_hash) is not str or not registry.HEX64.fullmatch(report_hash)
                or type(raw) is not bytes or not 1 <= len(raw) <= MAX_EVIDENCE_BYTES
                or type(head) is not str or not registry.HEX64.fullmatch(head)
                or registry._canonical(json.loads(raw.decode("utf-8"))) != raw
                or hashlib.sha256(custody.INCIDENT_DOMAIN + raw).hexdigest() != report_hash
                or _entry_digest(seq, prev, report_hash, raw) != head):
            raise ValueError("durable-ledger-tamper-or-history-gap")
        prior = head
    return len(rows), prior


def append_independent_custody_incident(
        database_path, left_inputs, right_inputs,
        expected_previous_entry_sha256, expected_next_sequence):
    """Persist only fully verified v5.2 conflict under an externally pinned CAS head."""
    if (type(expected_previous_entry_sha256) is not str
            or not registry.HEX64.fullmatch(expected_previous_entry_sha256)
            or type(expected_next_sequence) is not int
            or not 1 <= expected_next_sequence <= 1000000):
        return _deny("invalid-independent-ledger-head-pin")
    try:
        conflict = custody.inspect_cross_archive_custody_conflict(
            left_inputs, right_inputs)
        if "incident_report_sha256" not in conflict:
            return _deny("no-verified-custody-incident-for-persistence")
        raw = registry._canonical(conflict["incident_report"])
        if (len(raw) > MAX_EVIDENCE_BYTES
                or hashlib.sha256(custody.INCIDENT_DOMAIN + raw).hexdigest()
                != conflict["incident_report_sha256"]):
            return _deny("invalid-canonical-conflict-report")
        conn = _connect(database_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            count, previous = _scan(conn)
            if (previous != expected_previous_entry_sha256
                    or count + 1 != expected_next_sequence):
                conn.execute("ROLLBACK")
                return _deny("independent-ledger-head-cas-mismatch")
            entry_hash = _entry_digest(
                expected_next_sequence, previous,
                conflict["incident_report_sha256"], raw)
            conn.execute("""INSERT INTO incident_evidence
                (sequence, previous_entry_sha256, incident_report_sha256,
                raw_incident_report, entry_sha256)
                VALUES (?, ?, ?, ?, ?)""",
                (expected_next_sequence, previous,
                 conflict["incident_report_sha256"], raw, entry_hash))
            conn.execute("COMMIT")
        finally:
            conn.close()
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError,
            RecursionError, OverflowError):
        return _deny("incident-ledger-transaction-or-integrity-failure")
    return {"incident_ledger_valid": True, "incident_persisted": True,
            "incident_entry_sha256": entry_hash,
            "incident_report_sha256": conflict["incident_report_sha256"],
            "ledger_sequence": expected_next_sequence,
            "previous_entry_sha256": previous,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined",
            "reason": "verified-incident-durably-logged-release-blocked"}


def verify_durable_incident_ledger(
        database_path, expected_terminal_entry_sha256, expected_entry_count):
    """Check all rows and independently anchored terminal state."""
    if (type(expected_terminal_entry_sha256) is not str
            or not registry.HEX64.fullmatch(expected_terminal_entry_sha256)
            or type(expected_entry_count) is not int
            or not 0 <= expected_entry_count <= 1000000):
        return _deny("invalid-independent-ledger-terminal-anchor")
    try:
        conn = _connect(database_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            count, head = _scan(conn)
            conn.execute("COMMIT")
        finally:
            conn.close()
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError,
            RecursionError, OverflowError):
        return _deny("invalid-durable-ledger-integrity")
    if count != expected_entry_count or head != expected_terminal_entry_sha256:
        return _deny("durable-ledger-rollback-or-external-head-mismatch")
    return {"incident_ledger_valid": True, "incident_count": count,
            "terminal_entry_sha256": head, "recovery_attestation_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": "durable-ledger-integrity-only"}


def _recovery_statement(incident, candidate, nonce):
    return {
        "schema_version": "5.3.0",
        "incident_entry_sha256": incident["incident_entry_sha256"],
        "incident_report_sha256": incident["incident_report_sha256"],
        "ledger_sequence": incident["ledger_sequence"],
        "recovery_checkpoint_sha256": candidate["checkpoint_sha256"],
        "recovery_terminal_publication_sha256":
            candidate["terminal_publication_sha256"],
        "recovery_publication_count": candidate["publication_count"],
        "recovery_challenge_nonce_sha256": nonce}


def verify_independent_incident_recovery(
        database_path, expected_terminal_entry_sha256, expected_entry_count,
        candidate_custody_inputs, recovery_challenge_nonce_sha256,
        raw_recovery_attestation, expected_recovery_attestation_sha256,
        recovery_signatures, recovery_public_keys, recovery_organizations,
        revoked_recovery_signers):
    """Independent review only: never clears HOLD or promotes the candidate."""
    if (type(candidate_custody_inputs) is not dict
            or set(candidate_custody_inputs) != custody.ARGS
            or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                   for x in (recovery_challenge_nonce_sha256,
                             expected_recovery_attestation_sha256))
            or type(raw_recovery_attestation) is not bytes
            or not 1 <= len(raw_recovery_attestation) <= MAX_EVIDENCE_BYTES
            or type(recovery_signatures) is not list
            or not 2 <= len(recovery_signatures) <= MAX_SIGNERS
            or type(recovery_public_keys) is not dict
            or type(recovery_organizations) is not dict
            or type(revoked_recovery_signers) not in (set, frozenset)):
        return _deny("invalid-independent-recovery-policy")
    ledger = verify_durable_incident_ledger(
        database_path, expected_terminal_entry_sha256, expected_entry_count)
    if not ledger["incident_ledger_valid"] or expected_entry_count == 0:
        return _deny("unverified-recovery-incident-ledger")
    try:
        conn = _connect(database_path)
        try:
            row = conn.execute("""SELECT sequence, incident_report_sha256,
                raw_incident_report, entry_sha256 FROM incident_evidence
                ORDER BY sequence DESC LIMIT 1""").fetchone()
        finally:
            conn.close()
        if row is None or row[3] != expected_terminal_entry_sha256:
            return _deny("recovery-incident-head-changed")
        incident = {"ledger_sequence": row[0],
                    "incident_report_sha256": row[1],
                    "incident_entry_sha256": row[3]}
        report = json.loads(row[2].decode("utf-8"))
        candidate = custody.verify_independent_cross_archive_publication_custody(
            **candidate_custody_inputs)
        if not candidate["publication_custody_freshness_valid"]:
            return _deny("unverified-recovery-custody-candidate")
        if (candidate["genesis_policy_sha256"] != report["genesis_policy_sha256"]
                or candidate["publication_count"] < 2
                or candidate["terminal_publication_sha256"] not in (
                    report["left_terminal_publication_sha256"],
                    report["right_terminal_publication_sha256"])):
            return _deny("recovery-candidate-not-bound-to-incident-history")
        statement = json.loads(raw_recovery_attestation.decode("utf-8"))
        if (type(statement) is not dict or set(statement) != RECOVERY_FIELDS
                or registry._canonical(statement) != raw_recovery_attestation
                or statement != _recovery_statement(
                    incident, candidate, recovery_challenge_nonce_sha256)):
            return _deny("recovery-incident-attestation-binding-mismatch")
        digest = hashlib.sha256(
            RECOVERY_DOMAIN + raw_recovery_attestation).hexdigest()
        if digest != expected_recovery_attestation_sha256:
            return _deny("independent-recovery-attestation-pin-mismatch")
        prohibited_keys = set(candidate_custody_inputs["trusted_archive_keys"].values())
        prohibited_orgs = set(candidate_custody_inputs["archive_organizations"].values())
        prohibited_keys.update(candidate_custody_inputs["checkpoint_inputs"][
            "witness_public_keys"].values())
        prohibited_orgs.update(candidate_custody_inputs["checkpoint_inputs"][
            "witness_organizations"].values())
        ids, keys, orgs = set(), set(), set()
        for item in recovery_signatures:
            if type(item) is not dict or set(item) != {"signer_id", "signature_hex"}:
                return _deny("malformed-recovery-signer")
            sid, sig = item["signer_id"], item["signature_hex"]
            if (type(sid) is not str or not registry.ID.fullmatch(sid)
                    or type(sig) is not str or not registry.HEX128.fullmatch(sig)
                    or sid in ids or sid in revoked_recovery_signers):
                return _deny("duplicate-or-revoked-recovery-signer")
            key, org = recovery_public_keys.get(sid), recovery_organizations.get(sid)
            if (type(key) is not str or not registry.HEX64.fullmatch(key)
                    or type(org) is not str or not registry.ID.fullmatch(org)
                    or key in keys or key in prohibited_keys
                    or org in orgs or org in prohibited_orgs):
                return _deny("nonindependent-recovery-signer")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), RECOVERY_DOMAIN + raw_recovery_attestation)
            ids.add(sid)
            keys.add(key)
            orgs.add(org)
        if len(orgs) < 2:
            return _deny("insufficient-independent-recovery-quorum")
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError,
            UnicodeError, InvalidSignature, RecursionError, OverflowError):
        return _deny("invalid-recovery-evidence-or-signature")
    return {"recovery_attestation_valid": True, "incident_ledger_valid": True,
            "recovery_attestation_sha256": digest,
            "incident_entry_sha256": incident["incident_entry_sha256"],
            "recovery_signer_count": len(ids),
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined",
            "reason": "independent-recovery-evidence-verified-quarantine-not-lifted"}
