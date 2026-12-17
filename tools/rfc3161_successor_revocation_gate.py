#!/usr/bin/env python3
"""v8.7 managed denial-only successor admission review with durable anti-rollback."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("revocation_v86",
    Path(__file__).with_name("rfc3161_compact_successor_revocation.py"))
revocation=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(revocation)
remote,registry,evidence=revocation.remote,revocation.registry,revocation.evidence
ERRORS=revocation.ERRORS
DOMAIN=b"PALACO-SUCCESSOR-ADMISSION-DENIAL-V8.7\x00"
ROSTER_DOMAIN=b"PALACO-SUCCESSOR-ADMISSION-REVIEWERS-V8.7\x00"
CLAIM_DOMAIN=b"PALACO-SUCCESSOR-ADMISSION-CLAIM-V8.7\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,32768
TABLE="CREATE TABLE successor_admission_reviews(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 16), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
ACTIVATION="CREATE TABLE successor_activation(successor_id TEXT PRIMARY KEY NOT NULL)"
OBJECTS={"successor_admission_reviews":TABLE,"successor_activation":ACTIVATION}
for op in ("UPDATE","DELETE"):
    name="admission_review_no_"+op.lower()
    OBJECTS[name]="CREATE TRIGGER "+name+" BEFORE "+op+" ON successor_admission_reviews BEGIN SELECT RAISE(ABORT, 'immutable admission review'); END"
for op in ("INSERT","UPDATE","DELETE"):
    name="activation_no_"+op.lower()
    OBJECTS[name]="CREATE TRIGGER "+name+" BEFORE "+op+" ON successor_activation BEGIN SELECT RAISE(ABORT, 'GO-13 activation denied'); END"


def _deny(reason,**fields):
    return {**revocation._deny(reason),"admission_review_valid":False,
            "admission_denial_recorded":False,"admission_granted":False,
            "managed_activation_fenced":False,"successor_revoked_in_review":False,**fields}


def _separate(path,revocation_path,source):
    evidence._separate(path,revocation_path)
    revocation._separate(path,source)
    revocation._separate(revocation_path,source)


def _capture(revocation_path,revocation_head,revocation_count,source,witnesses,witness_pin):
    if type(revocation_count) is not int or not 1<=revocation_count<=revocation.MAX_EVENTS:
        raise ValueError("nonempty pinned revocation history required")
    prefixes,state=revocation._source(source)
    conn=revocation._open(revocation_path,False)
    try:
        last,used,blocked=revocation._scan(conn,revocation_head,revocation_count,source,
                                           prefixes,state,witnesses,witness_pin)
        history={}
        for seq,raw,digest in conn.execute(
                "SELECT seq,CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest FROM successor_revocations ORDER BY seq"):
            c=json.loads(raw)["claim"]
            history[seq]=(digest,c)
        for roster in (witnesses,):
            state["ids"].update(roster["keys"])
            state["keys"].update(roster["keys"].values())
            state["orgs"].update(roster["organizations"].values())
        return history,state,used,last==source["count"]
    finally:
        conn.close()


def _policy(reviewers,pin,state):
    if (not remote._hex(pin) or remote._digest(ROSTER_DOMAIN,reviewers)!=pin
            or set(reviewers["keys"]).intersection(state["ids"])
            or set(reviewers["keys"].values()).intersection(state["keys"])
            or set(reviewers["organizations"].values()).intersection(state["orgs"])):
        raise ValueError("independent admission reviewers required")


def _claim(history,revision,head,count,pin,sid,nonce):
    digest,c=history[revision]
    blocked=sid in c["blocked_successor_ids"]
    return {"schema_version":"8.7.0","sender_head_sha256":c["sender_head_sha256"],
            "closure_sha256":c["closure_sha256"],"continuity_head_sha256":c["continuity_head_sha256"],
            "continuity_event_count":c["continuity_event_count"],"revocation_head_sha256":digest,
            "revocation_event_count":revision,"revocation_roster_sha256":c["revocation_roster_sha256"],
            "blocked_ids_sha256":hashlib.sha256(registry._canonical(c["blocked_successor_ids"])).hexdigest(),
            "previous_review_sha256":head,"previous_review_count":count,"reviewer_roster_sha256":pin,
            "successor_id":sid,"requested_action":"ACTIVATE","challenge_sha256":nonce,
            "verdict":"DENY_REVOKED" if blocked else "DENY_QUARANTINE",
            "authorization_granted":False,"quarantine_required":True}


def _check(event,history,state,source_used,reviewers,pin,head,count,last,used):
    if type(event) is not dict or set(event)!={"claim","signatures"}:
        raise ValueError("invalid review envelope")
    c=event["claim"]
    revision,sid,nonce=c["revocation_event_count"],c["successor_id"],c["challenge_sha256"]
    if (type(revision) is not int or revision<last or revision not in history
            or not remote._hex(sid) or not remote._hex(nonce)
            or nonce in used|source_used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]
            or registry._canonical(c)!=registry._canonical(_claim(history,revision,head,count,pin,sid,nonce))):
        raise ValueError("review replay, rollback or binding mismatch")
    evidence._quorum(reviewers,event["signatures"],CLAIM_DOMAIN,registry._canonical(c),
                     state["keys"],state["orgs"])
    used.add(nonce)
    return revision


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    if actual!=OBJECTS or conn.execute("SELECT COUNT(*) FROM successor_activation").fetchone()[0]:
        raise ValueError("managed activation fence or schema mismatch")


def _open(path,write):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if write and not conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            for sql in OBJECTS.values():
                conn.execute(sql)
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,head,count,history,state,source_used,reviewers,pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid review anchors")
    _policy(reviewers,pin,state)
    previous,actual,last=GENESIS,0,0
    used=set()
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest "
            "FROM successor_admission_reviews ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("review chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical review")
        last=_check(event,history,state,source_used,reviewers,pin,previous,actual,last,used)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent review anchor mismatch")
    return last,used


def prepare_admission_denial(path,head,count,revocation_path,revocation_head,revocation_count,
        source,witnesses,witness_pin,reviewers,reviewer_pin,successor_id,nonce):
    conn=None
    try:
        source,witnesses,reviewers=copy.deepcopy((source,witnesses,reviewers))
        _separate(path,revocation_path,source)
        history,state,source_used,current=_capture(revocation_path,revocation_head,revocation_count,
                                                    source,witnesses,witness_pin)
        _policy(reviewers,reviewer_pin,state)
        if count==0 and head==GENESIS and not Path(path).exists():
            last,used=0,set()
        else:
            conn=_open(path,False)
            last,used=_scan(conn,head,count,history,state,source_used,reviewers,reviewer_pin)
        if (not current or count>=MAX_EVENTS or revocation_count<last
                or not remote._hex(successor_id) or not remote._hex(nonce)
                or nonce in used|source_used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]):
            raise ValueError("stale policy, capacity or replay")
        return _deny("denial proposal reviewed hold",denial_claim_prepared=True,
                     claim=_claim(history,revocation_count,head,count,reviewer_pin,successor_id,nonce))
    except ERRORS:
        return _deny("admission review preparation denied",denial_claim_prepared=False)
    finally:
        if conn is not None:
            conn.close()


def record_admission_denial(path,head,count,revocation_path,revocation_head,revocation_count,
        source,witnesses,witness_pin,reviewers,reviewer_pin,successor_id,nonce,signatures):
    conn=None
    try:
        source,witnesses,reviewers,signatures=copy.deepcopy((source,witnesses,reviewers,signatures))
        _separate(path,revocation_path,source)
        history,state,source_used,current=_capture(revocation_path,revocation_head,revocation_count,
                                                    source,witnesses,witness_pin)
        if not current:
            raise ValueError("revocation ledger stale")
        conn=_open(path,True)
        last,used=_scan(conn,head,count,history,state,source_used,reviewers,reviewer_pin)
        if count>=MAX_EVENTS:
            raise ValueError("review capacity")
        claim=_claim(history,revocation_count,head,count,reviewer_pin,successor_id,nonce)
        event={"claim":claim,"signatures":signatures}
        _check(event,history,state,source_used,reviewers,reviewer_pin,head,count,last,used)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("review size")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO successor_admission_reviews VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("admission denial committed hold",admission_review_valid=True,
                     admission_denial_recorded=True,managed_activation_fenced=True,
                     successor_revoked_in_review=claim["verdict"]=="DENY_REVOKED",
                     verdict=claim["verdict"],handoff_quarantine_active=True,
                     temporal_quarantine_active=True,review_head_sha256=terminal,review_event_count=count+1)
    except ERRORS:
        return _deny("admission denied; review commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_admission_denials(path,head,count,revocation_path,revocation_head,revocation_count,
        source,witnesses,witness_pin,reviewers,reviewer_pin):
    conn=None
    try:
        source,witnesses,reviewers=copy.deepcopy((source,witnesses,reviewers))
        _separate(path,revocation_path,source)
        history,state,source_used,current=_capture(revocation_path,revocation_head,revocation_count,
                                                    source,witnesses,witness_pin)
        if type(count) is not int or count<1:
            raise ValueError("empty review history")
        conn=_open(path,False)
        last,used=_scan(conn,head,count,history,state,source_used,reviewers,reviewer_pin)
        return _deny("historical admission denials audited hold",admission_review_valid=True,
                     managed_activation_fenced=True,source_current=current and last==revocation_count,
                     consumed_review_challenges=len(used),review_head_sha256=head,review_event_count=count,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("admission review audit denied")
    finally:
        if conn is not None:
            conn.close()
