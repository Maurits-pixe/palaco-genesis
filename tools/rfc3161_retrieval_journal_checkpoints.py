#!/usr/bin/env python3
"""PALACO v5.8 — independent retrieval journal checkpoints, read-only reconciliation."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature

_spec = importlib.util.spec_from_file_location(
    "palaco_durable_retrieval_v57",
    Path(__file__).with_name("rfc3161_durable_remote_replica_evidence.py"))
journal = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(journal)
remote = journal.remote
registry = journal.registry
DOMAIN = b"PALACO-RETRIEVAL-JOURNAL-CHECKPOINT-V5.8\x00"
ROSTER_DOMAIN = b"PALACO-RETRIEVAL-CHECKPOINT-ROSTER-V5.8\x00"
MAX_WITNESSES = 8
MAX_STATEMENT = 4096
MAX_CRASH_GAP = 2


def _deny(reason, **fields):
    return {**journal._deny(reason), "retrieval_checkpoint_valid": False,
            "crash_reconciliation_valid": False, "split_view_detected": False,
            "external_checkpoint_published": False, **fields}


def _roster(keys, organizations, revoked):
    return {"keys": keys, "organizations": organizations, "revoked": sorted(revoked)}


def _claim(journal_id, prior_checkpoint, prior_head, prior_count, head, count,
           pending, nonce_count, verified_count, roster_pin, challenge, mode):
    return {"schema_version": "5.8.0", "journal_id": journal_id,
            "prior_checkpoint_sha256": prior_checkpoint,
            "prior_head_sha256": prior_head, "prior_event_count": prior_count,
            "head_sha256": head, "event_count": count,
            "pending_reservation_sha256": pending,
            "consumed_nonce_count": nonce_count, "verified_batch_count": verified_count,
            "roster_sha256": roster_pin, "challenge_nonce_sha256": challenge, "mode": mode}


def _verify(path, journal_id, prior_checkpoint, prior_head, prior_count,
            head, count, roster_pin, challenge, mode, keys, organizations,
            revoked, raw_statement, signatures, expected_checkpoint_sha256):
    conn = None
    try:
        if (type(journal_id) is not str or not registry.ID.fullmatch(journal_id)
                or not all(remote._hex(x) for x in (prior_checkpoint, prior_head, head,
                    roster_pin, challenge, expected_checkpoint_sha256))
                or type(prior_count) is not int or type(count) is not int
                or not 0 <= prior_count < count <= journal.MAX_EVENTS
                or mode not in ("checkpoint", "crash-reconcile")
                or (mode == "crash-reconcile" and count - prior_count > MAX_CRASH_GAP)
                or type(keys) is not dict or type(organizations) is not dict
                or type(revoked) not in (set, frozenset)
                or not 2 <= len(keys) <= MAX_WITNESSES
                or type(signatures) is not dict or set(signatures) != set(keys)
                or set(keys) != set(organizations)
                or type(raw_statement) is not bytes
                or not 1 <= len(raw_statement) <= MAX_STATEMENT):
            return _deny("invalid-checkpoint-policy"), ()
        keys, organizations, revoked, signatures = (
            dict(keys), dict(organizations), set(revoked), dict(signatures))
        if (any(type(x) is not str or not registry.ID.fullmatch(x) for x in revoked)
                or remote._digest(ROSTER_DOMAIN, _roster(keys, organizations, revoked)) != roster_pin):
            return _deny("external-checkpoint-roster-pin-mismatch"), ()
        conn = journal._open(path, False)
        pending, used, verified = journal._scan(conn, head, count)
        # Entire chain, prefix, and role inventory are read in one SQLite snapshot.
        heads = [journal.GENESIS]
        prohibited_keys, prohibited_orgs = set(), set()
        for digest, raw in conn.execute(
                "SELECT digest, raw FROM retrieval_events ORDER BY seq"):
            heads.append(digest)
            event = json.loads(raw.decode("utf-8"))
            if event["kind"] == "reserve":
                prohibited_keys.update(event["policy"]["keys"].values())
                prohibited_orgs.update(event["policy"]["organizations"].values())
        if len(heads) != count + 1 or heads[prior_count] != prior_head:
            return _deny("prior-anchor-not-in-verified-journal-prefix"), ()
        expected = _claim(journal_id, prior_checkpoint, prior_head, prior_count,
                          head, count, pending[0] if pending else None,
                          len(used), verified, roster_pin, challenge, mode)
        if raw_statement != registry._canonical(expected):
            return _deny("checkpoint-statement-binding-mismatch"), ()
        digest = hashlib.sha256(DOMAIN + raw_statement).hexdigest()
        if digest != expected_checkpoint_sha256:
            return _deny("external-checkpoint-digest-mismatch"), ()
        for sid, key in keys.items():
            org, sig = organizations[sid], signatures[sid]
            if (type(sid) is not str or not registry.ID.fullmatch(sid)
                    or sid in revoked or not remote._hex(key) or key in prohibited_keys
                    or type(org) is not str or not registry.ID.fullmatch(org)
                    or org in prohibited_orgs or type(sig) is not str
                    or not registry.HEX128.fullmatch(sig)):
                return _deny("nonindependent-or-revoked-checkpoint-witness"), ()
            remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + raw_statement)
            prohibited_keys.add(key)
            prohibited_orgs.add(org)
        return _deny("checkpoint-verified-no-external-publication-or-release",
                     retrieval_journal_valid=True, retrieval_checkpoint_valid=True,
                     crash_reconciliation_valid=mode == "crash-reconcile",
                     checkpoint_sha256=digest, journal_id=journal_id,
                     prior_checkpoint_sha256=prior_checkpoint,
                     prior_head_sha256=prior_head, prior_event_count=prior_count,
                     journal_head_sha256=head, journal_event_count=count,
                     pending_reservation_sha256=pending[0] if pending else None,
                     consumed_nonce_count=len(used), verified_batch_count=verified), tuple(heads)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, InvalidSignature):
        return _deny("invalid-checkpoint-journal-or-signature"), ()
    finally:
        if conn is not None:
            conn.close()


def verify_retrieval_journal_checkpoint(path, journal_id, prior_checkpoint,
                                        prior_head, prior_count, head, count,
                                        roster_pin, challenge, mode, keys,
                                        organizations, revoked, raw_statement,
                                        signatures, expected_checkpoint_sha256):
    """Verify a signed advance from a caller-authenticated previous checkpoint.

    Caller must independently authenticate prior anchors, the roster, challenge,
    and expected checkpoint digest. This function never publishes an anchor,
    authorizes a writer, resumes a request, or releases quarantine.
    """
    return _verify(**locals())[0]


def inspect_retrieval_checkpoint_split_view(left_inputs, right_inputs):
    """Compare two independently authenticated views from a common prior anchor.

    Reuse each verified SQLite snapshot's head sequence; no second file read.
    Unequal lengths alone are not forks. A signed divergent common index is.
    """
    try:
        if type(left_inputs) is not dict or type(right_inputs) is not dict:
            return _deny("invalid-competing-checkpoint-inputs")
        left, left_heads = _verify(**copy.deepcopy(left_inputs))
        right, right_heads = _verify(**copy.deepcopy(right_inputs))
        if not (left["retrieval_checkpoint_valid"] and right["retrieval_checkpoint_valid"]):
            return _deny("unverified-competing-checkpoints")
        for field in ("journal_id", "prior_checkpoint_sha256", "prior_head_sha256",
                      "prior_event_count"):
            if left[field] != right[field]:
                return _deny("unrelated-checkpoint-origins")
        for index in range(left["prior_event_count"] + 1, min(len(left_heads), len(right_heads))):
            if left_heads[index] != right_heads[index]:
                return _deny("independently-signed-retrieval-journal-split-view",
                             split_view_detected=True, divergence_event_index=index,
                             left_checkpoint_sha256=left["checkpoint_sha256"],
                             right_checkpoint_sha256=right["checkpoint_sha256"],
                             left_divergent_head_sha256=left_heads[index],
                             right_divergent_head_sha256=right_heads[index])
        return _deny("same-journal-prefix-no-proven-split-view")
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError, OverflowError):
        return _deny("invalid-competing-checkpoint-inputs")
