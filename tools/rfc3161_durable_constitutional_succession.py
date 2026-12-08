#!/usr/bin/env python3
"""v6.4 offline succession ledger and independent signed time observations."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "role_history_v63", Path(__file__).with_name("rfc3161_constitutional_role_succession.py"))
history = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)
evidence, registry, remote = history.evidence, history.registry, history.remote
DOMAIN = b"PALACO-CONSTITUTIONAL-SUCCESSION-LEDGER-V6.4\x00"
TIME_DOMAIN = b"PALACO-CONSTITUTIONAL-TIME-OBSERVATION-V6.4\x00"
ROSTER_DOMAIN = b"PALACO-CONSTITUTIONAL-TIME-ROSTER-V6.4\x00"
GENESIS = hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS, MAX_BYTES = 64, 2 * 1024 * 1024
MAX_SKEW = 300
MAX_UNIX = 253402300799
ORIGIN_FIELDS = ("genesis_policy", "genesis_policy_pin", "genesis_trust",
                 "genesis_trust_pin", "genesis_governance_signatures")
SCHEMA = """CREATE TABLE IF NOT EXISTS succession_evidence(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS succession_no_update BEFORE UPDATE ON succession_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable succession evidence'); END;
    CREATE TRIGGER IF NOT EXISTS succession_no_delete BEFORE DELETE ON succession_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable succession evidence'); END;"""


def _deny(reason, **fields):
    return {**history._deny(reason), "succession_ledger_valid": False,
            "temporal_observation_recorded": False, "trusted_signing_time_proven": False,
            "external_time_anchor_published": False, **fields}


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


def _time_claim(payload, previous, count, roster_pin, nonce, observed_unix):
    return {"schema_version": "6.4.0", "ledger_previous_sha256": previous,
            "ledger_event_index": count+1, "time_roster_sha256": roster_pin,
            "payload_sha256": hashlib.sha256(registry._canonical(payload)).hexdigest(),
            "time_nonce_sha256": nonce, "observed_unix": observed_unix}


def _apply(event, previous, count, current, used, last_time, genesis_policy_pin,
           genesis_trust_pin, time_roster, time_roster_pin):
    if type(event) is not dict or set(event) != {"payload","time_claim","time_signatures"}:
        raise ValueError("invalid succession event")
    payload, claim = event["payload"], event["time_claim"]
    if type(payload) is not dict or set(payload) != {"kind","history","review"}:
        raise ValueError("invalid succession payload")
    h = payload["history"]
    if (h["genesis_policy_pin"] != genesis_policy_pin
            or h["genesis_trust_pin"] != genesis_trust_pin):
        raise ValueError("external genesis pins mismatch")
    states, _, transition_nonces = history._history(**h)
    terminal = states[len(states)]
    if current is None:
        if payload["kind"] != "genesis" or h["transitions"] or payload["review"] is not None:
            raise ValueError("genesis must be first")
    else:
        if any(h[k] != current[k] for k in ORIGIN_FIELDS):
            raise ValueError("historical genesis substitution")
        old_entries, new_entries = current["transitions"], h["transitions"]
        if payload["kind"] == "transition":
            if (len(new_entries) != len(old_entries)+1 or new_entries[:-1] != old_entries
                    or payload["review"] is not None):
                raise ValueError("not exact one-step succession")
            nonce = new_entries[-1]["nonce"]
            if nonce in used:
                raise ValueError("transition nonce replay")
            used.add(nonce)
        elif payload["kind"] == "review":
            if h != current or type(payload["review"]) is not dict:
                raise ValueError("review requires current registered history")
            review = payload["review"]
            if set(review) != {"historical_revision","writer_id","expected_evidence_sha256",
                    "nonce","writer_signature","auditor_signatures"}:
                raise ValueError("invalid historical review")
            if review["nonce"] in used or not history.verify_historical_authority_review(
                    history_inputs=h, **review)["historical_authority_review_valid"]:
                raise ValueError("invalid or replayed historical review")
            used.add(review["nonce"])
        else:
            raise ValueError("invalid event kind")
    # All historical identities, including revoked members, are excluded.
    members = terminal["members"]
    if set(members).intersection(time_roster["keys"]):
        raise ValueError("time witness identity collision")
    if (not remote._hex(time_roster_pin)
            or remote._digest(ROSTER_DOMAIN,time_roster) != time_roster_pin):
        raise ValueError("time roster pin mismatch")
    if type(claim) is not dict:
        raise ValueError("invalid time claim")
    nonce, observed = claim["time_nonce_sha256"], claim["observed_unix"]
    if (not remote._hex(nonce) or nonce in used or nonce in transition_nonces
            or type(observed) is not int or not 1 <= observed <= MAX_UNIX
            or observed < last_time
            or claim != _time_claim(payload,previous,count,time_roster_pin,nonce,observed)):
        raise ValueError("time observation binding, monotonicity or replay mismatch")
    evidence._quorum(time_roster,event["time_signatures"],TIME_DOMAIN,
        registry._canonical(claim), [m["key"] for m in members.values()],
        [m["organization"] for m in members.values()])
    used.add(nonce)
    return h, observed


def _scan(conn, head, count, genesis_policy_pin, genesis_trust_pin,
          time_roster, time_roster_pin):
    if (not all(remote._hex(x) for x in (head,genesis_policy_pin,genesis_trust_pin,time_roster_pin))
            or type(count) is not int or not 0 <= count <= MAX_EVENTS
            or remote._digest(ROSTER_DOMAIN,time_roster) != time_roster_pin):
        raise ValueError("invalid external anchors")
    previous, actual, current, used, last_time = GENESIS, 0, None, set(), 0
    for seq, prev, size, raw, digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=2097152 "
            "THEN raw ELSE NULL END,digest FROM succession_evidence ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous
                or type(raw) is not bytes or not 1<=size<=MAX_BYTES
                or _hash(previous,seq,raw)!=digest):
            raise ValueError("succession ledger integrity mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical succession evidence")
        current,last_time=_apply(event,previous,actual,current,used,last_time,
            genesis_policy_pin,genesis_trust_pin,time_roster,time_roster_pin)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("external ledger anchor mismatch")
    return current,used,last_time


def record_temporal_succession_event(path, head, count, genesis_policy_pin,
        genesis_trust_pin, time_roster, time_roster_pin, event, externally_authenticated_now):
    """Append signed observation only; caller authenticates all roots and current time."""
    conn=None
    try:
        event,time_roster=copy.deepcopy((event,time_roster))
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES or type(externally_authenticated_now) is not int:
            return _deny("invalid-event-budget-or-time")
        observed=event["time_claim"]["observed_unix"]
        if (type(observed) is not int or not 1<=externally_authenticated_now<=MAX_UNIX
                or not 0<=externally_authenticated_now-observed<=MAX_SKEW):
            return _deny("stale-or-future-time-observation")
        conn=_open(path,True)
        current,used,last_time=_scan(conn,head,count,genesis_policy_pin,genesis_trust_pin,
                                    time_roster,time_roster_pin)
        if count>=MAX_EVENTS:
            return _deny("succession-ledger-capacity")
        h,last_time=_apply(event,head,count,current,used,last_time,
            genesis_policy_pin,genesis_trust_pin,time_roster,time_roster_pin)
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO succession_evidence VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("signed-observation-recorded-hold",succession_ledger_valid=True,
                     temporal_observation_recorded=True,role_succession_history_valid=True,
                     ledger_head_sha256=terminal,ledger_event_count=count+1,
                     revision=h["expected_revision"],last_observed_unix=last_time)
    except evidence.ERRORS:
        return _deny("temporal-succession-append-denied")
    finally:
        if conn is not None:
            conn.close()


def audit_temporal_succession_ledger(path,head,count,genesis_policy_pin,
        genesis_trust_pin,time_roster,time_roster_pin):
    conn=None
    try:
        conn=_open(path,False)
        h,used,last_time=_scan(conn,head,count,genesis_policy_pin,genesis_trust_pin,
                              copy.deepcopy(time_roster),time_roster_pin)
        if h is None:
            return _deny("no-registered-genesis")
        return _deny("signed-observations-audited-hold",succession_ledger_valid=True,
                     role_succession_history_valid=True,ledger_head_sha256=head,
                     ledger_event_count=count,revision=h["expected_revision"],
                     terminal_role_state_sha256=h["expected_terminal_state_sha256"],
                     terminal_role_chain_sha256=h["expected_terminal_chain_sha256"],
                     consumed_nonce_count=len(used),last_observed_unix=last_time)
    except evidence.ERRORS:
        return _deny("temporal-succession-audit-denied")
    finally:
        if conn is not None:
            conn.close()
