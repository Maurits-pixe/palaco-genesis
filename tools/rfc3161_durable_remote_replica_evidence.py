#!/usr/bin/env python3
"""v5.7 append-only retrieval journal, external CAS anchors, HOLD only.

A trusted local SQLite file is required. Reserve nonces before network I/O;
a failed or interrupted batch never reuses them. No automatic recovery.
"""
import copy
import hashlib
import importlib.util
import json
import secrets
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature

_spec = importlib.util.spec_from_file_location(
    "palaco_remote_v56",
    Path(__file__).with_name("rfc3161_authenticated_replica_recovery_extension.py"))
remote = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(remote)
registry = remote.registry
DOMAIN = b"PALACO-REMOTE-RETRIEVAL-JOURNAL-V5.7\x00"
GENESIS = hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS = 4096
MAX_EVENT_BYTES = 65536
SCHEMA = """CREATE TABLE IF NOT EXISTS retrieval_events(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS retrieval_no_update BEFORE UPDATE ON retrieval_events
    BEGIN SELECT RAISE(ABORT, 'immutable retrieval journal'); END;
    CREATE TRIGGER IF NOT EXISTS retrieval_no_delete BEFORE DELETE ON retrieval_events
    BEGIN SELECT RAISE(ABORT, 'immutable retrieval journal'); END;"""


def _deny(reason, **fields):
    return {**remote._deny(reason), "retrieval_journal_valid": False,
            "durable_retrieval_verified": False, **fields}


def _hash(previous, seq, raw):
    return hashlib.sha256(DOMAIN + bytes.fromhex(previous) +
                          seq.to_bytes(8, "big") + raw).hexdigest()


def _open(path, write):
    if write:
        conn = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            return conn
        except BaseException:
            conn.close()
            raise
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro",
                           uri=True, isolation_level=None, timeout=5)
    conn.execute("BEGIN")
    return conn


def _reservation(args, endpoints, pin):
    return {"kind": "reserve", "policy": remote._policy(args, endpoints),
            "policy_sha256": pin,
            "binding": {k: args[k] for k in (
                "challenge_nonce_sha256", "expected_ledger_head_sha256",
                "expected_ledger_entry_count", "expected_snapshot_sha256")},
            "nonces": {rid: secrets.token_hex(32) for rid in sorted(endpoints)}}


def _validate_reservation(event):
    if set(event) != {"kind", "policy", "policy_sha256", "binding", "nonces"}:
        raise ValueError("invalid reservation fields")
    policy, binding, nonces = event["policy"], event["binding"], event["nonces"]
    if (type(policy) is not dict or set(policy) != {"keys", "organizations", "revoked", "endpoints"}
            or type(binding) is not dict or set(binding) != {
                "challenge_nonce_sha256", "expected_ledger_head_sha256",
                "expected_ledger_entry_count", "expected_snapshot_sha256"}
            or type(binding["expected_ledger_entry_count"]) is not int
            or not 1 <= binding["expected_ledger_entry_count"] <= remote.replica.MAX_SNAPSHOT_ROWS
            or not all(remote._hex(v) for k, v in binding.items() if k != "expected_ledger_entry_count")
            or not remote._hex(event["policy_sha256"])
            or remote._digest(remote.POLICY_DOMAIN, policy) != event["policy_sha256"]
            or type(nonces) is not dict or not 2 <= len(nonces) <= remote.replica.MAX_REPLICAS
            or any(type(policy[k]) is not dict or set(policy[k]) != set(nonces)
                   for k in ("keys", "organizations", "endpoints"))
            or type(policy["revoked"]) is not list
            or any(type(x) is not str for x in policy["revoked"])
            or any(type(rid) is not str or not registry.ID.fullmatch(rid)
                   or rid in policy["revoked"] or not remote._hex(nonces[rid])
                   or not remote._hex(policy["keys"][rid])
                   or type(policy["organizations"][rid]) is not str
                   or not registry.ID.fullmatch(policy["organizations"][rid]) for rid in nonces)
            or any(len(set(values)) != len(nonces) for values in (
                nonces.values(), policy["keys"].values(), policy["organizations"].values()))):
        raise ValueError("invalid reserved policy or nonces")
    endpoints = [remote._endpoint(x) for x in policy["endpoints"].values()]
    if any(len({x[i] for x in endpoints}) != len(endpoints) for i in range(3)):
        raise ValueError("shared endpoint identity")


def _validate_receipts(reservation, receipts):
    policy, nonces = reservation["policy"], reservation["nonces"]
    if type(receipts) is not dict or set(receipts) != set(nonces):
        raise ValueError("incomplete receipt quorum")
    for rid, receipt in receipts.items():
        expected = remote._claim(rid, reservation["binding"],
                                 reservation["policy_sha256"], nonces[rid])
        if (type(receipt) is not dict or set(receipt) != {
                "claim", "signature_hex", "response_sha256", "snapshot_bytes"}
                or registry._canonical(receipt["claim"]) != registry._canonical(expected)
                or type(receipt["signature_hex"]) is not str
                or not registry.HEX128.fullmatch(receipt["signature_hex"])
                or not remote._hex(receipt["response_sha256"])
                or type(receipt["snapshot_bytes"]) is not int
                or not 1 <= receipt["snapshot_bytes"] <= remote.base.MAX_SNAPSHOT_BYTES):
            raise ValueError("invalid durable receipt")
        remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy["keys"][rid])).verify(
            bytes.fromhex(receipt["signature_hex"]),
            remote.DOMAIN + registry._canonical(expected))


def _scan(conn, expected_head, expected_count):
    if (not remote._hex(expected_head) or type(expected_count) is not int
            or not 0 <= expected_count <= MAX_EVENTS):
        raise ValueError("invalid independent journal anchor")
    previous, count, pending, used, verified = GENESIS, 0, None, set(), 0
    for seq, prev, size, raw, digest in conn.execute(
            "SELECT seq, previous, length(raw), CASE WHEN length(raw)<=65536 "
            "THEN raw ELSE NULL END, digest FROM retrieval_events ORDER BY seq"):
        count += 1
        if (count > MAX_EVENTS or seq != count or prev != previous
                or type(raw) is not bytes or not 1 <= size <= MAX_EVENT_BYTES
                or not remote._hex(digest) or _hash(previous, count, raw) != digest):
            raise ValueError("journal chain mismatch")
        event = json.loads(raw.decode("utf-8"))
        if type(event) is not dict or registry._canonical(event) != raw:
            raise ValueError("noncanonical event")
        if event.get("kind") == "reserve":
            if pending is not None:
                raise ValueError("concurrent outstanding reservation")
            _validate_reservation(event)
            nonces = set(event["nonces"].values())
            if used.intersection(nonces):
                raise ValueError("replayed nonce")
            used.update(nonces)
            pending = (digest, event)
        elif event.get("kind") in ("complete", "failed", "abandon"):
            if (pending is None or set(event) != {"kind", "reservation_sha256", "receipts"}
                    or event["reservation_sha256"] != pending[0]):
                raise ValueError("orphaned or mismatched completion")
            if event["kind"] == "complete":
                _validate_receipts(pending[1], event["receipts"])
                verified += 1
            elif event["receipts"] != {}:
                raise ValueError("failed reservation cannot certify receipts")
            pending = None
        else:
            raise ValueError("unknown journal event")
        previous = digest
    if previous != expected_head or count != expected_count:
        raise ValueError("external journal anchor mismatch")
    return pending, used, verified


def _append(conn, head, count, event):
    raw = registry._canonical(event)
    if count >= MAX_EVENTS or not 1 <= len(raw) <= MAX_EVENT_BYTES:
        raise ValueError("journal capacity exceeded")
    digest = _hash(head, count + 1, raw)
    conn.execute("INSERT INTO retrieval_events VALUES (?, ?, ?, ?)",
                 (count + 1, head, raw, digest))
    return digest


def audit_retrieval_journal(path, expected_head, expected_count):
    conn = None
    try:
        conn = _open(path, False)
        pending, used, verified = _scan(conn, expected_head, expected_count)
        return _deny("journal-audited-hold", retrieval_journal_valid=True,
                     journal_head_sha256=expected_head, journal_event_count=expected_count,
                     pending_reservation_sha256=pending[0] if pending else None,
                     consumed_nonce_count=len(used), verified_batch_count=verified)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, InvalidSignature):
        return _deny("journal-audit-failed")
    finally:
        if conn is not None:
            conn.close()


def _finish(path, head, count, kind, receipts):
    conn = None
    try:
        conn = _open(path, True)
        pending, _, _ = _scan(conn, head, count)
        if pending is None or pending[0] != head:
            raise ValueError("missing reservation")
        if kind == "complete":
            _validate_receipts(pending[1], receipts)
        elif kind not in ("failed", "abandon") or receipts != {}:
            raise ValueError("invalid completion")
        terminal = _append(conn, head, count, {
            "kind": kind, "reservation_sha256": head, "receipts": receipts})
        conn.execute("COMMIT")
        return _deny("durable-" + kind + "-hold", retrieval_journal_valid=True,
                     durable_retrieval_verified=kind == "complete",
                     journal_head_sha256=terminal, journal_event_count=count + 1)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, InvalidSignature):
        return _deny("journal-completion-failed")
    finally:
        if conn is not None:
            conn.close()


def abandon_interrupted_retrieval(path, expected_head, expected_count):
    """Operator closes a known pending batch without ever recycling its nonces."""
    return _finish(path, expected_head, expected_count, "abandon", {})


def retrieve_and_record(path, expected_head, expected_count, replica_inputs,
                        endpoints, expected_policy_sha256):
    """Commit a reservation before issuing GETs; complete atomically after full quorum.

    An interrupted reservation blocks further batches until explicitly abandoned.
    Caller must independently preserve the returned head/count, including the
    reservation head on completion failure. No transaction spans network I/O.
    """
    conn = None
    try:
        args, endpoints = copy.deepcopy(replica_inputs), copy.deepcopy(endpoints)
        if not remote.replica.verify_independent_incident_replica_receipts(**args)[
                "independent_incident_replication_valid"]:
            return _deny("unverified-replica-receipts")
        reservation = _reservation(args, endpoints, expected_policy_sha256)
        _validate_reservation(reservation)
        conn = _open(path, True)
        pending, used, _ = _scan(conn, expected_head, expected_count)
        if (pending is not None or used.intersection(reservation["nonces"].values())
                or expected_count > MAX_EVENTS - 2):
            return _deny("reservation-conflict-or-capacity")
        head = _append(conn, expected_head, expected_count, reservation)
        conn.execute("COMMIT")
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, InvalidSignature):
        return _deny("journal-reservation-failed")
    finally:
        if conn is not None:
            conn.close()
    receipts = {}
    result = remote._verify_remote(args, endpoints, expected_policy_sha256,
                                   reservation["nonces"], receipts)
    success = result["authenticated_remote_replica_retrieval_valid"]
    terminal = _finish(path, head, expected_count + 1,
                       "complete" if success else "failed", receipts if success else {})
    if not terminal["retrieval_journal_valid"]:
        return _deny("completion-unconfirmed-operator-reconciliation-required",
                     reservation_sha256=head, reservation_event_count=expected_count + 1)
    return terminal
