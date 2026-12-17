#!/usr/bin/env python3
"""PALACO v5.9 — durable publication claims and replayable fork evidence."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature

_spec = importlib.util.spec_from_file_location(
    "palaco_checkpoint_v58",
    Path(__file__).with_name("rfc3161_retrieval_journal_checkpoints.py"))
checkpoint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checkpoint)
remote, registry = checkpoint.remote, checkpoint.registry
DOMAIN = b"PALACO-CHECKPOINT-EVIDENCE-V5.9\x00"
ARCHIVE_DOMAIN = b"PALACO-CHECKPOINT-PUBLICATION-V5.9\x00"
ROSTER_DOMAIN = b"PALACO-CHECKPOINT-ARCHIVES-V5.9\x00"
GENESIS = hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS, MAX_BYTES, MAX_SUFFIX = 2048, 2 * 1024 * 1024, 12
ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
          RecursionError, OverflowError, InvalidSignature)
SCHEMA = """CREATE TABLE IF NOT EXISTS checkpoint_evidence(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON checkpoint_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable evidence'); END;
    CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON checkpoint_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable evidence'); END;"""


def _deny(reason, **fields):
    return {**checkpoint._deny(reason), "evidence_journal_valid": False,
            "publication_receipts_recorded": False, "split_view_incident_recorded": False,
            **fields}


def _hash(previous, seq, raw):
    return hashlib.sha256(DOMAIN + bytes.fromhex(previous) +
                          seq.to_bytes(8, "big") + raw).hexdigest()


def _open(path, write):
    if not write:
        conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro",
                               uri=True, isolation_level=None, timeout=5)
        conn.execute("BEGIN")
        return conn
    conn = sqlite3.connect(path, isolation_level=None, timeout=5)
    try:
        conn.execute("PRAGMA synchronous=FULL")
        conn.executescript(SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        return conn
    except BaseException:
        conn.close()
        raise


def _separate(path, other):
    a, b = Path(path).resolve(), Path(other).resolve()
    if a == b or (a.exists() and b.exists() and a.samefile(b)):
        raise ValueError("evidence journal must be separate")


def _envelope(args):
    return {"statement": json.loads(args["raw_statement"].decode("utf-8")),
            "digest": args["expected_checkpoint_sha256"],
            "roster": checkpoint._roster(args["keys"], args["organizations"], args["revoked"]),
            "signatures": args["signatures"]}


def _quorum(roster, signatures, domain, raw, prohibited_keys=(), prohibited_orgs=()):
    if (type(roster) is not dict or set(roster) != {"keys", "organizations", "revoked"}
            or type(roster["keys"]) is not dict or type(roster["organizations"]) is not dict
            or type(roster["revoked"]) is not list
            or any(type(x) is not str or not registry.ID.fullmatch(x) for x in roster["revoked"])
            or roster["revoked"] != sorted(set(roster["revoked"]))
            or type(signatures) is not dict or not 2 <= len(signatures) <= 8
            or set(signatures) != set(roster["keys"]) or set(signatures) != set(roster["organizations"])):
        raise ValueError("invalid signature roster")
    seen_keys, seen_orgs = set(prohibited_keys), set(prohibited_orgs)
    for sid, sig in signatures.items():
        key, org = roster["keys"][sid], roster["organizations"][sid]
        if (type(sid) is not str or not registry.ID.fullmatch(sid)
                or sid in roster["revoked"] or not remote._hex(key) or key in seen_keys
                or type(org) is not str or not registry.ID.fullmatch(org) or org in seen_orgs
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
            raise ValueError("nonindependent or revoked witness")
        remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(sig), domain + raw)
        seen_keys.add(key)
        seen_orgs.add(org)


def _check_envelope(env):
    if type(env) is not dict or set(env) != {"statement", "digest", "roster", "signatures"}:
        raise ValueError("invalid envelope")
    s = env["statement"]
    fields = {"schema_version", "journal_id", "prior_checkpoint_sha256", "prior_head_sha256",
              "prior_event_count", "head_sha256", "event_count", "pending_reservation_sha256",
              "consumed_nonce_count", "verified_batch_count", "roster_sha256",
              "challenge_nonce_sha256", "mode"}
    if (type(s) is not dict or set(s) != fields or s["schema_version"] != "5.8.0"
            or type(s["journal_id"]) is not str or not registry.ID.fullmatch(s["journal_id"])
            or any(not remote._hex(s[k]) for k in ("prior_checkpoint_sha256", "prior_head_sha256",
                "head_sha256", "roster_sha256", "challenge_nonce_sha256"))
            or any(type(s[k]) is not int for k in ("prior_event_count", "event_count",
                "consumed_nonce_count", "verified_batch_count"))
            or not 0 <= s["prior_event_count"] < s["event_count"] <= checkpoint.journal.MAX_EVENTS
            or not 0 <= s["consumed_nonce_count"] <= 8*s["event_count"]
            or not 0 <= s["verified_batch_count"] <= s["event_count"]//2
            or (s["pending_reservation_sha256"] is not None
                and s["pending_reservation_sha256"] != s["head_sha256"])
            or s["mode"] not in ("checkpoint", "crash-reconcile")
            or (s["mode"] == "crash-reconcile"
                and s["event_count"]-s["prior_event_count"] > checkpoint.MAX_CRASH_GAP)):
        raise ValueError("invalid checkpoint statement")
    raw = registry._canonical(s)
    if (len(raw) > checkpoint.MAX_STATEMENT
            or hashlib.sha256(checkpoint.DOMAIN + raw).hexdigest() != env["digest"]
            or remote._digest(checkpoint.ROSTER_DOMAIN, env["roster"]) != s["roster_sha256"]):
        raise ValueError("checkpoint digest mismatch")
    _quorum(env["roster"], env["signatures"], checkpoint.DOMAIN, raw)
    return s


def _receipt(env, pin, nonce):
    s = env["statement"]
    return {"schema_version": "5.9.0", "journal_id": s["journal_id"],
            "checkpoint_sha256": env["digest"], "head_sha256": s["head_sha256"],
            "event_count": s["event_count"], "archive_roster_sha256": pin,
            "publication_nonce_sha256": nonce}


def _suffix(view, index, anchor):
    """Authenticate the stored ancestor using the signed terminal digest."""
    conn = checkpoint.journal._open(view["path"], False)
    try:
        rows = conn.execute("SELECT seq, previous, length(raw), "
            "CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END, digest "
            "FROM retrieval_events WHERE seq>? AND seq<=? ORDER BY seq",
            (index, view["count"])).fetchall()
        if len(rows) != view["count"]-index or len(rows) > MAX_SUFFIX:
            raise ValueError("unavailable or excessive suffix")
        result = []
        previous = anchor
        for offset, (seq, prev, size, raw, digest) in enumerate(rows, index+1):
            if (seq != offset or prev != previous or type(raw) is not bytes
                    or not 1 <= size <= checkpoint.journal.MAX_EVENT_BYTES
                    or checkpoint.journal._hash(previous, seq, raw) != digest):
                raise ValueError("changed suffix")
            result.append(raw.hex())
            previous = digest
        if previous != view["head"]:
            raise ValueError("terminal proof mismatch")
        return result
    finally:
        conn.close()


def _fork(event):
    if set(event) != {"kind", "views", "comparison_index", "heads", "suffixes"}:
        raise ValueError("invalid incident fields")
    views, heads, suffixes, index = (event["views"], event["heads"], event["suffixes"],
                                     event["comparison_index"])
    if (type(views) is not list or len(views) != 2 or type(heads) is not list
            or len(heads) != 2 or not all(remote._hex(x) for x in heads) or heads[0] == heads[1]
            or type(suffixes) is not list or len(suffixes) != 2 or type(index) is not int):
        raise ValueError("invalid fork proof")
    left, right = [_check_envelope(x) for x in views]
    if (views[0]["digest"] >= views[1]["digest"]
            or any(left[k] != right[k] for k in ("journal_id", "prior_checkpoint_sha256",
                "prior_head_sha256", "prior_event_count"))
            or index != min(left["event_count"], right["event_count"])
            or index <= left["prior_event_count"]):
        raise ValueError("inconsistent fork origins")
    for s, head, suffix in zip((left, right), heads, suffixes):
        if type(suffix) is not list or len(suffix) != s["event_count"]-index or len(suffix)>MAX_SUFFIX:
            raise ValueError("invalid fork suffix length")
        previous = head
        for seq, encoded in enumerate(suffix, index+1):
            if type(encoded) is not str or not 2 <= len(encoded) <= 2*checkpoint.journal.MAX_EVENT_BYTES:
                raise ValueError("unbounded fork event")
            raw = bytes.fromhex(encoded)
            if raw.hex() != encoded or not raw:
                raise ValueError("noncanonical fork event")
            previous = checkpoint.journal._hash(previous, seq, raw)
        if previous != s["head_sha256"]:
            raise ValueError("fork proof not bound to signed head")
    return left["journal_id"], tuple(x["digest"] for x in views)


def _apply(event, latest, nonces, incidents, frozen):
    if type(event) is not dict:
        raise ValueError("invalid event")
    if event.get("kind") == "publication":
        if set(event) != {"kind", "checkpoint", "archive_roster", "archive_pin",
                          "publication_nonce", "archive_signatures"}:
            raise ValueError("invalid publication fields")
        env = event["checkpoint"]
        s = _check_envelope(env)
        jid, nonce = s["journal_id"], event["publication_nonce"]
        challenges = {nonce, s["challenge_nonce_sha256"]}
        if (jid in frozen or not remote._hex(nonce) or len(challenges) != 2
                or nonces.intersection(challenges)):
            raise ValueError("frozen journal or replayed challenge")
        if jid in latest and latest[jid] != (s["prior_checkpoint_sha256"],
                s["prior_head_sha256"], s["prior_event_count"]):
            raise ValueError("publication succession mismatch")
        if remote._digest(ROSTER_DOMAIN, event["archive_roster"]) != event["archive_pin"]:
            raise ValueError("archive roster pin mismatch")
        raw = registry._canonical(_receipt(env, event["archive_pin"], nonce))
        _quorum(event["archive_roster"], event["archive_signatures"], ARCHIVE_DOMAIN, raw,
                env["roster"]["keys"].values(), env["roster"]["organizations"].values())
        latest[jid] = (env["digest"], s["head_sha256"], s["event_count"])
        nonces.update(challenges)
    elif event.get("kind") == "split-view":
        jid, pair = _fork(event)
        if pair in incidents:
            raise ValueError("duplicate fork evidence")
        incidents.add(pair)
        frozen.add(jid)
    else:
        raise ValueError("unknown event")


def _scan(conn, head, count):
    if not remote._hex(head) or type(count) is not int or not 0 <= count <= MAX_EVENTS:
        raise ValueError("invalid external journal anchor")
    previous, actual = GENESIS, 0
    state = ({}, set(), set(), set())
    for seq, prev, size, raw, digest in conn.execute(
            "SELECT seq, previous, length(raw), CASE WHEN length(raw)<=2097152 "
            "THEN raw ELSE NULL END, digest FROM checkpoint_evidence ORDER BY seq"):
        actual += 1
        if (actual > MAX_EVENTS or seq != actual or prev != previous
                or type(raw) is not bytes or not 1 <= size <= MAX_BYTES
                or _hash(previous, seq, raw) != digest):
            raise ValueError("evidence chain mismatch")
        event = json.loads(raw.decode("utf-8"))
        if registry._canonical(event) != raw:
            raise ValueError("noncanonical evidence")
        _apply(event, *state)
        previous = digest
    if actual != count or previous != head:
        raise ValueError("external journal anchor mismatch")
    return state


def _append(path, head, count, event):
    conn = None
    try:
        conn = _open(path, True)
        _apply(event, *_scan(conn, head, count))
        raw = registry._canonical(event)
        if count >= MAX_EVENTS or not 1 <= len(raw) <= MAX_BYTES:
            raise ValueError("evidence capacity exceeded")
        terminal = _hash(head, count+1, raw)
        conn.execute("INSERT INTO checkpoint_evidence VALUES (?, ?, ?, ?)",
                     (count+1, head, raw, terminal))
        conn.execute("COMMIT")
        return _deny("durable-evidence-recorded-hold", evidence_journal_valid=True,
                     publication_receipts_recorded=event["kind"] == "publication",
                     split_view_incident_recorded=event["kind"] == "split-view",
                     split_view_detected=event["kind"] == "split-view",
                     evidence_head_sha256=terminal, evidence_event_count=count+1)
    except ERRORS:
        return _deny("evidence-append-denied")
    finally:
        if conn is not None:
            conn.close()


def record_checkpoint_publication(path, head, count, checkpoint_inputs, archive_keys,
                                  archive_organizations, revoked_archives,
                                  expected_archive_pin, publication_nonce, archive_signatures):
    """Store signed claims, not proof of actual off-host publication."""
    try:
        args = copy.deepcopy(checkpoint_inputs)
        _separate(path, args["path"])
        if not checkpoint.verify_retrieval_journal_checkpoint(**args)["retrieval_checkpoint_valid"]:
            return _deny("unverified-publication-checkpoint")
        if type(revoked_archives) not in (set, frozenset):
            return _deny("invalid-archive-revocations")
        roster = checkpoint._roster(copy.deepcopy(archive_keys),
                                    copy.deepcopy(archive_organizations), revoked_archives)
        return _append(path, head, count, {"kind": "publication",
            "checkpoint": _envelope(args), "archive_roster": roster,
            "archive_pin": expected_archive_pin, "publication_nonce": publication_nonce,
            "archive_signatures": copy.deepcopy(archive_signatures)})
    except ERRORS:
        return _deny("invalid-publication-evidence")


def record_split_view_incident(path, head, count, left_inputs, right_inputs):
    """Prove different ancestors at the shorter signed terminal index."""
    try:
        pairs = []
        for args in (copy.deepcopy(left_inputs), copy.deepcopy(right_inputs)):
            _separate(path, args["path"])
            checked, heads = checkpoint._verify(**args)
            if not checked["retrieval_checkpoint_valid"]:
                return _deny("unverified-competing-checkpoint")
            pairs.append((_envelope(args), args, heads))
        pairs.sort(key=lambda x: x[0]["digest"])
        index = min(p[1]["count"] for p in pairs)
        if any(p[1]["count"]-index > MAX_SUFFIX for p in pairs):
            return _deny("fork-proof-suffix-exceeds-budget")
        ancestors = [p[2][index] for p in pairs]
        if ancestors[0] == ancestors[1]:
            return _deny("same-prefix-no-proven-fork")
        event = {"kind": "split-view", "views": [p[0] for p in pairs],
                 "comparison_index": index, "heads": ancestors,
                 "suffixes": [_suffix(p[1], index, ancestor)
                              for p, ancestor in zip(pairs, ancestors)]}
        return _append(path, head, count, event)
    except ERRORS:
        return _deny("invalid-split-view-evidence")


def audit_checkpoint_evidence(path, head, count):
    conn = None
    try:
        conn = _open(path, False)
        _, nonces, incidents, frozen = _scan(conn, head, count)
        return _deny("evidence-audited-no-external-publication-proof",
                     evidence_journal_valid=True, evidence_head_sha256=head,
                     evidence_event_count=count, consumed_challenge_count=len(nonces),
                     publication_count=count-len(incidents), incident_count=len(incidents),
                     frozen_journal_ids=sorted(frozen))
    except ERRORS:
        return _deny("evidence-audit-denied")
    finally:
        if conn is not None:
            conn.close()
