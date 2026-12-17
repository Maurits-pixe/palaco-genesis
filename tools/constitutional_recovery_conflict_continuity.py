#!/usr/bin/env python3
"""v11.0 append-only, independently pinned recovery conflict observations."""
import copy
import hashlib
import importlib.util
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("fork_v109",
    Path(__file__).with_name("constitutional_recovery_fork_checkpoint.py"))
fork=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fork)
ledger,vault,succession=fork.ledger,fork.vault,fork.succession
ERRORS=ledger.ERRORS
DOMAIN=b"PALACO-RECOVERY-CONFLICT-CONTINUITY-V11.0\0"
ORIGIN_DOMAIN=b"PALACO-RECOVERY-CONFLICT-ORIGIN-V11.0\0"
CLAIM_DOMAIN=b"PALACO-RECOVERY-CONFLICT-OBSERVATION-V11.0\0"
MAX_EVENTS=8
MAX_BYTES=131072
TABLE="CREATE TABLE conflict_events(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 8), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER conflict_no_"+op.lower()+" BEFORE "+op+
        " ON conflict_events BEGIN SELECT RAISE(ABORT, 'sealed conflict observation'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {"schema_version":"11.0.0","history_valid":False,"observation_prepared":False,
            "observation_recorded":False,"conflict_quarantine_required":True,
            "operational_quarantine_enforced":False,"external_independence_proven":False,
            "global_freshness_proven":False,"authorization_granted":False,"release":"HOLD",
            "reason":reason,**fields}


def _origin(prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin):
    s=ledger._origin(prior,recovery,recovery_pin,policy_pin)
    vault._roster(witnesses,witness_pin)
    reserved=succession._union(s["retired_custody"],s["retired_reviewers"])
    for roster in (s["current"],s["reviewers"],recovery):
        reserved=succession._union(reserved,succession._roles(roster))
    if succession._overlap(reserved,succession._roles(witnesses)):
        raise ValueError("observer overlaps origin")
    origin=vault._digest(ORIGIN_DOMAIN,{"recovery_origin":s["origin"],
            "recovery_roster_sha256":recovery_pin,"policy_sha256":policy_pin,
            "witness_roster_sha256":witness_pin})
    return {"origin":origin,"recovery_origin":s["origin"],"head":origin,"count":0,
            "conflict":False,"nonces":set(s["used"]),"pairs":set()}


def _result(s,**fields):
    return _deny("conflict history verified hold",history_valid=True,origin_sha256=s["origin"],
                 ledger_head_sha256=s["head"],event_count=s["count"],
                 historical_conflict_recorded=s["conflict"],**fields)


def prepare_origin(prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin):
    try:
        return _result(_origin(*copy.deepcopy((prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin))))
    except ERRORS:
        return _deny("origin denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"conflict_events":TABLE}
    expected.update({"conflict_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("conflict schema mismatch")


def _close_empty(conn):
    conn.close()
    return None


def _open(path,write,genesis):
    p=Path(path)
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink!=1)):
        raise ValueError("invalid register file")
    if not write and not p.exists() and genesis:
        return None
    conn=sqlite3.connect(path if write else p.resolve().as_uri()+"?mode=ro",uri=not write,
                         isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            if genesis and conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is None:
                conn.execute(TABLE)
                for sql in FENCES.values():
                    conn.execute(sql)
        else:
            conn.execute("BEGIN")
            if genesis and conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is None:
                return _close_empty(conn)
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _claim(s,path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce):
    if s["count"]>=MAX_EVENTS or not fork.hex64(nonce) or nonce in s["nonces"]:
        raise ValueError("observation capacity or challenge reuse")
    comparison=fork._proposal(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce)
    if comparison["origin_sha256"]!=s["recovery_origin"]:
        raise ValueError("origin mismatch")
    pair=tuple(sorted(x["ledger_head_sha256"] for x in comparison["branches"]))
    if pair in s["pairs"]:
        raise ValueError("duplicate branch comparison")
    return {"schema_version":"11.0.0","origin_sha256":s["origin"],
            "previous_ledger_sha256":s["head"],"previous_event_count":s["count"],
            "comparison":comparison,
            "historical_conflict_recorded":s["conflict"] or comparison["historical_fork_detected"]
                   or comparison["cross_branch_replay_detected"],
            "authorization_granted":False,"release":"HOLD"}


def _digest(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(4,"big")+raw).hexdigest()


def _apply(s,c,raw):
    s["head"]=_digest(s["head"],s["count"]+1,raw)
    s["count"]+=1
    s["conflict"]=c["historical_conflict_recorded"]
    s["nonces"].add(c["comparison"]["challenge_sha256"])
    s["pairs"].add(tuple(sorted(x["ledger_head_sha256"] for x in c["comparison"]["branches"])))


def _scan(conn,s,head,count,history,path,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin):
    rows=[] if conn is None else conn.execute(
        "SELECT seq,previous,CASE WHEN length(raw)<=? THEN raw ELSE NULL END,digest "
        "FROM conflict_events ORDER BY seq LIMIT 9",(MAX_BYTES,)).fetchall()
    if len(rows)!=count:
        raise ValueError("independent count mismatch")
    for (seq,previous,raw,digest),views in zip(rows,history):
        if (seq!=s["count"]+1 or previous!=s["head"] or type(raw) is not bytes
                or digest!=_digest(previous,seq,raw)):
            raise ValueError("observation chain mismatch")
        e=vault.snapshot.assurance._decode(raw)
        if type(e) is not dict or set(e)!={"claim","signatures"} or vault._canonical(e)!=raw:
            raise ValueError("invalid observation envelope")
        c=_claim(s,path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,
                 e["claim"]["comparison"]["challenge_sha256"])
        if vault._canonical(c)!=vault._canonical(e["claim"]):
            raise ValueError("historical comparison mismatch")
        succession._signatures(witnesses,e["signatures"],CLAIM_DOMAIN,c)
        _apply(s,c,raw)
    if s["head"]!=head:
        raise ValueError("independent terminal anchor mismatch")


def _operate(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,
             views=None,nonce=None,signatures=None,operation="audit"):
    conn=None
    try:
        history,prior,recovery,witnesses,views,signatures=copy.deepcopy(
            (history,prior,recovery,witnesses,views,signatures))
        if (type(count) is not int or not 0<=count<=MAX_EVENTS or not fork.hex64(head)
                or type(history) is not list or len(history)!=count):
            raise ValueError("invalid external anchors")
        s=_origin(prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin)
        for pair in history+([] if operation=="audit" else [views]):
            fork._separate(path,pair,prior)
        ledger._separate(path,prior["views"])
        conn=_open(path,operation=="record",count==0 and head==s["origin"])
        _scan(conn,s,head,count,history,path,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin)
        if operation=="audit":
            return _result(s)
        c=_claim(s,path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce)
        if operation=="prepare":
            return _deny("observation prepared hold",observation_prepared=True,claim=c)
        succession._signatures(witnesses,signatures,CLAIM_DOMAIN,c)
        raw=vault._canonical({"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("observation capacity")
        _apply(s,c,raw)
        conn.execute("INSERT INTO conflict_events VALUES (?,?,?,?)",(s["count"],head,raw,s["head"]))
        conn.execute("COMMIT")
        return _result(s,observation_recorded=True)
    except ERRORS:
        return _deny("conflict operation denied or commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def prepare_observation(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,views,nonce):
    return _operate(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,
                    views,nonce,operation="prepare")


def record_observation(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,views,nonce,signatures):
    return _operate(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,
                    views,nonce,signatures,operation="record")


def audit_history(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin):
    return _operate(path,head,count,history,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin)
