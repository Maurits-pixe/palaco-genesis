#!/usr/bin/env python3
"""PALACO v5.4 — pinned incident snapshot replica receipts and recovery continuity.

Offline independent Ed25519 receipt verification for exact durable v5.3
incident rows and bounded ordered signed recovery statements. External
snapshot/head pins and signer roots are required; neither possession by
remote archives nor actual cross-host replication is established.
Every outcome remains GO-13 DRAFT/HOLD/DENY.
"""
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_durable_incident_v53",
    Path(__file__).with_name("rfc3161_durable_archive_incident_recovery.py"))
incident = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(incident)
registry = incident.registry

SNAPSHOT_DOMAIN = b"PALACO-INCIDENT-LEDGER-SNAPSHOT-V5.4\x00"
REPLICA_DOMAIN = b"PALACO-INCIDENT-LEDGER-REPLICA-V5.4\x00"
RECOVERY_CHAIN_DOMAIN = b"PALACO-INCIDENT-RECOVERY-CHAIN-V5.4\x00"
MAX_REPLICAS = 8
MAX_RECOVERIES = 16
MAX_RECEIPT_BYTES = 4096
MAX_SNAPSHOT_ROWS = 100000
REPLICA_FIELDS = frozenset({
    "schema_version", "replica_id", "ledger_head_sha256", "ledger_entry_count",
    "ledger_snapshot_sha256", "incident_report_sha256", "challenge_nonce_sha256"})
RECOVERY_FIELDS = frozenset({
    "schema_version", "ordinal", "previous_recovery_sha256",
    "incident_head_sha256", "incident_entry_count",
    "recovery_attestation_sha256", "recovery_checkpoint_sha256",
    "terminal_publication_sha256", "publication_count"})


def _deny(reason):
    return {"independent_incident_replication_valid": False,
            "historical_recovery_continuity_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _snapshot(database_path, expected_head, expected_count):
    checked = incident.verify_durable_incident_ledger(
        database_path, expected_head, expected_count)
    if not checked["incident_ledger_valid"]:
        raise ValueError("unverified-durable-incident-ledger")
    if expected_count < 1 or expected_count > MAX_SNAPSHOT_ROWS:
        raise ValueError("invalid-snapshot-entry-count")
    conn = incident._connect(database_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        count, head = incident._scan(conn)
        rows = conn.execute("""SELECT sequence, previous_entry_sha256,
            incident_report_sha256, raw_incident_report, entry_sha256
            FROM incident_evidence ORDER BY sequence""").fetchall()
        conn.execute("COMMIT")
    finally:
        conn.close()
    if count != expected_count or head != expected_head:
        raise ValueError("changed-durable-incident-ledger-head")
    records = [{
        "sequence": seq, "previous_entry_sha256": prev,
        "incident_report_sha256": report_sha,
        "incident_report": json.loads(raw.decode("utf-8")),
        "entry_sha256": row_sha}
        for seq, prev, report_sha, raw, row_sha in rows]
    return hashlib.sha256(
        SNAPSHOT_DOMAIN + registry._canonical(records)).hexdigest(), records[-1]["incident_report_sha256"]


def _receipt(statement, signature, key):
    if (type(statement) is not bytes
            or not 1 <= len(statement) <= MAX_RECEIPT_BYTES
            or type(signature) is not str
            or not registry.HEX128.fullmatch(signature)
            or type(key) is not str
            or not registry.HEX64.fullmatch(key)):
        raise ValueError("invalid-signed-receipt")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        bytes.fromhex(signature), REPLICA_DOMAIN + statement)


def verify_independent_incident_replica_receipts(
        database_path, expected_ledger_head_sha256, expected_ledger_entry_count,
        expected_snapshot_sha256, challenge_nonce_sha256,
        replica_receipts, replica_keys, replica_organizations, revoked_replicas):
    """Two signed exact-byte snapshot claims; caller authenticates policy pins."""
    if (any(type(x) is not str or not registry.HEX64.fullmatch(x)
            for x in (expected_ledger_head_sha256, expected_snapshot_sha256,
                      challenge_nonce_sha256))
            or type(expected_ledger_entry_count) is not int
            or type(replica_receipts) is not dict
            or not 2 <= len(replica_receipts) <= MAX_REPLICAS
            or type(replica_keys) is not dict
            or type(replica_organizations) is not dict
            or type(revoked_replicas) not in (set, frozenset)
            or set(replica_receipts) != set(replica_keys)
            or set(replica_keys) != set(replica_organizations)):
        return _deny("invalid-independent-replica-policy")
    try:
        snapshot, last_report = _snapshot(
            database_path, expected_ledger_head_sha256,
            expected_ledger_entry_count)
        if snapshot != expected_snapshot_sha256:
            return _deny("external-incident-snapshot-pin-mismatch")
        keys, orgs, receipts = set(), set(), []
        for rid, item in sorted(replica_receipts.items()):
            if (type(rid) is not str or not registry.ID.fullmatch(rid)
                    or rid in revoked_replicas or type(item) is not dict
                    or set(item) != {"raw_receipt", "signature_hex"}):
                return _deny("invalid-or-revoked-replica-identity")
            raw, signature = item["raw_receipt"], item["signature_hex"]
            if type(raw) is not bytes or not 1 <= len(raw) <= MAX_RECEIPT_BYTES:
                return _deny("invalid-replica-receipt-size")
            claim = json.loads(raw.decode("utf-8"))
            if (type(claim) is not dict or set(claim) != REPLICA_FIELDS
                    or registry._canonical(claim) != raw
                    or claim != {
                        "schema_version": "5.4.0", "replica_id": rid,
                        "ledger_head_sha256": expected_ledger_head_sha256,
                        "ledger_entry_count": expected_ledger_entry_count,
                        "ledger_snapshot_sha256": snapshot,
                        "incident_report_sha256": last_report,
                        "challenge_nonce_sha256": challenge_nonce_sha256}):
                return _deny("replica-head-or-snapshot-substitution")
            key, org = replica_keys[rid], replica_organizations[rid]
            if (type(org) is not str or not registry.ID.fullmatch(org)
                    or key in keys or org in orgs):
                return _deny("nonindependent-incident-replica")
            _receipt(raw, signature, key)
            keys.add(key)
            orgs.add(org)
            receipts.append({"replica_id": rid,
                             "receipt_sha256": hashlib.sha256(
                                 REPLICA_DOMAIN + raw).hexdigest()})
        return {
            "independent_incident_replication_valid": True,
            "historical_recovery_continuity_valid": False,
            "ledger_head_sha256": expected_ledger_head_sha256,
            "ledger_entry_count": expected_ledger_entry_count,
            "ledger_snapshot_sha256": snapshot,
            "replica_count": len(receipts), "replica_receipts": receipts,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined",
            "reason": "two-signed-replica-claims-no-confirmed-remote-storage"}
    except (ValueError, KeyError, TypeError, UnicodeError, InvalidSignature,
            sqlite3.Error, OSError, RecursionError, OverflowError):
        return _deny("invalid-replica-signature-or-durable-ledger")
        

def _recovery_chain_entry(previous, ordinal, incident_head, count, attestation, candidate):
    return {
        "schema_version": "5.4.0", "ordinal": ordinal,
        "previous_recovery_sha256": previous,
        "incident_head_sha256": incident_head, "incident_entry_count": count,
        "recovery_attestation_sha256": attestation,
        "recovery_checkpoint_sha256": candidate["checkpoint_sha256"],
        "terminal_publication_sha256": candidate["terminal_publication_sha256"],
        "publication_count": candidate["publication_count"]}


def verify_historical_recovery_continuity(
        database_path, expected_ledger_head_sha256, expected_ledger_entry_count,
        recovery_entries, expected_initial_recovery_sha256,
        expected_terminal_recovery_sha256, recovery_keys,
        recovery_organizations, revoked_recovery_signers):
    """Verify multiple v5.3 recovery attestations and monotonic candidate progress.

    Entries: {"v53_inputs": dict, "raw_chain_entry": bytes,
              "signature_set": [{"signer_id", "signature_hex"}]}.
    """
    if (type(recovery_entries) is not list
            or not 2 <= len(recovery_entries) <= MAX_RECOVERIES
            or any(type(x) is not str or not registry.HEX64.fullmatch(x)
                   for x in (expected_ledger_head_sha256,
                             expected_initial_recovery_sha256,
                             expected_terminal_recovery_sha256))
            or type(expected_ledger_entry_count) is not int
            or type(recovery_keys) is not dict
            or type(recovery_organizations) is not dict
            or type(revoked_recovery_signers) not in (set, frozenset)):
        return _deny("invalid-historical-recovery-policy")
    ledger = incident.verify_durable_incident_ledger(
        database_path, expected_ledger_head_sha256, expected_ledger_entry_count)
    if not ledger["incident_ledger_valid"] or expected_ledger_entry_count < 1:
        return _deny("unverified-historical-recovery-ledger")
    previous = expected_initial_recovery_sha256
    previous_count = -1
    for ordinal, item in enumerate(recovery_entries, 1):
        if (type(item) is not dict
                or set(item) != {"v53_inputs", "raw_chain_entry", "signature_set"}
                or type(item["v53_inputs"]) is not dict):
            return _deny("malformed-historical-recovery-entry")
        args = item["v53_inputs"]
        if (args.get("expected_terminal_entry_sha256") != expected_ledger_head_sha256
                or args.get("expected_entry_count") != expected_ledger_entry_count
                or args.get("database_path") != database_path):
            return _deny("recovery-ledger-snapshot-rollback")
        try:
            verified = incident.verify_independent_incident_recovery(**args)
            if not verified["recovery_attestation_valid"]:
                return _deny("unverified-historical-recovery-attestation")
            candidate = incident.custody.verify_independent_cross_archive_publication_custody(
                **args["candidate_custody_inputs"])
            if not candidate["publication_custody_freshness_valid"]:
                return _deny("unverified-historical-recovery-candidate")
            raw = item["raw_chain_entry"]
            if type(raw) is not bytes or not 1 <= len(raw) <= MAX_RECEIPT_BYTES:
                return _deny("invalid-recovery-history-entry-size")
            signed = json.loads(raw.decode("utf-8"))
            expected = _recovery_chain_entry(
                previous, ordinal, expected_ledger_head_sha256,
                expected_ledger_entry_count,
                verified["recovery_attestation_sha256"], candidate)
            if (type(signed) is not dict or set(signed) != RECOVERY_FIELDS
                    or registry._canonical(signed) != raw or signed != expected
                    or candidate["publication_count"] < previous_count):
                return _deny("recovery-history-link-or-progress-rollback")
            signatures = item["signature_set"]
            if type(signatures) is not list or not 2 <= len(signatures) <= MAX_RECOVERIES:
                return _deny("insufficient-recovery-history-quorum")
            ids, keys, orgs = set(), set(), set()
            for signature in signatures:
                if type(signature) is not dict or set(signature) != {
                        "signer_id", "signature_hex"}:
                    return _deny("malformed-recovery-history-signature")
                sid, sig = signature["signer_id"], signature["signature_hex"]
                if (type(sid) is not str or not registry.ID.fullmatch(sid)
                        or sid in ids or sid in revoked_recovery_signers
                        or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
                    return _deny("duplicate-or-revoked-recovery-history-signer")
                key, org = recovery_keys.get(sid), recovery_organizations.get(sid)
                if (type(key) is not str or not registry.HEX64.fullmatch(key)
                        or type(org) is not str or not registry.ID.fullmatch(org)
                        or key in keys or org in orgs):
                    return _deny("nonindependent-recovery-history-signer")
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                    bytes.fromhex(sig), RECOVERY_CHAIN_DOMAIN + raw)
                ids.add(sid)
                keys.add(key)
                orgs.add(org)
            previous = hashlib.sha256(RECOVERY_CHAIN_DOMAIN + raw).hexdigest()
            previous_count = candidate["publication_count"]
        except (InvalidSignature, ValueError, KeyError, TypeError, UnicodeError,
                sqlite3.Error, OSError, RecursionError, OverflowError):
            return _deny("invalid-recovery-history-evidence-or-signature")
    if previous != expected_terminal_recovery_sha256:
        return _deny("independently-pinned-recovery-history-terminal-mismatch")
    return {"historical_recovery_continuity_valid": True,
            "independent_incident_replication_valid": False,
            "terminal_recovery_sha256": previous,
            "recovery_count": len(recovery_entries),
            "incident_head_sha256": expected_ledger_head_sha256,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined",
            "reason": "independent-recovery-history-verified-no-quarantine-release"}
