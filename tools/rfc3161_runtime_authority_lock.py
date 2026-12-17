#!/usr/bin/env python3
"""v9.2 current rotated review authority lock; never execution authorization."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("rotation_v91",
    Path(__file__).with_name("rfc3161_runtime_trust_rotation.py"))
rotation=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rotation)
remote,registry,evidence=rotation.remote,rotation.registry,rotation.evidence
ERRORS=rotation.ERRORS
DOMAIN=b"PALACO-RUNTIME-AUTHORITY-LOCK-V9.2\x00"
CLAIM_DOMAIN=b"PALACO-CURRENT-AUTHORITY-REVIEW-V9.2\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,65536
FIELDS={"path","head","count","origin","oversight","oversight_pin"}
TABLE="CREATE TABLE authority_reviews(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 16), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
ACTIVATION="CREATE TABLE authority_activation(authority_id TEXT PRIMARY KEY NOT NULL)"
OBJECTS={"authority_reviews":TABLE,"authority_activation":ACTIVATION}
for op in ("UPDATE","DELETE"):
    name="authority_review_no_"+op.lower()
    OBJECTS[name]="CREATE TRIGGER "+name+" BEFORE "+op+" ON authority_reviews BEGIN SELECT RAISE(ABORT, 'immutable authority review'); END"
for op in ("INSERT","UPDATE","DELETE"):
    name="authority_activation_no_"+op.lower()
    OBJECTS[name]="CREATE TRIGGER "+name+" BEFORE "+op+" ON authority_activation BEGIN SELECT RAISE(ABORT, 'GO-13 authority activation denied'); END"


def _deny(reason,**fields):
    return {**rotation._deny(reason),"authority_lock_valid":False,
            "authority_review_prepared":False,"authority_review_recorded":False,
            "current_quorum_review_valid":False,"managed_authority_activation_fenced":False,
            "operational_authority_enforced":False,**fields}


def _capture(path,source):
    if (type(source) is not dict or set(source)!=FIELDS
            or type(source["count"]) is not int or not 1<=source["count"]<=rotation.MAX_EVENTS
            or not remote._hex(source["head"])):
        raise ValueError("nonempty pinned rotation history required")
    evidence._separate(path,source["path"])
    rotation._origin(path,source["origin"],source["oversight"],source["oversight_pin"])
    state=rotation._origin(source["path"],source["origin"],source["oversight"],source["oversight_pin"])
    conn=rotation._open(source["path"],False)
    try:
        previous,actual=rotation.GENESIS,0
        history={}
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                "FROM runtime_trust_rotations ORDER BY seq"):
            if (actual>=rotation.MAX_EVENTS or seq!=actual+1 or prev!=previous
                    or type(raw) is not bytes or not 1<=len(raw)<=rotation.MAX_BYTES
                    or rotation._hash(previous,seq,raw)!=digest):
                raise ValueError("rotation chain mismatch")
            event=json.loads(raw)
            if registry._canonical(event)!=raw:
                raise ValueError("noncanonical rotation")
            rotation._check(event,state,source["origin"],source["oversight"],source["oversight_pin"],previous,actual)
            history[seq]=(digest,copy.deepcopy(state["roster"]),sorted(state["retired_ids"]),
                          sorted(state["retired_keys"]),sorted(state["retired_orgs"]))
            previous,actual=digest,seq
        if previous!=source["head"] or actual!=source["count"]:
            raise ValueError("independent rotation anchor mismatch")
        return history,state["used"]
    finally:
        conn.close()


def _claim(source,history,revision,head,count,nonce,subject):
    digest,roster,ids,keys,orgs=history[revision]
    if type(subject) is not str or not registry.ID.fullmatch(subject):
        raise ValueError("invalid authority identity")
    verdict=("DENY_RETIRED" if subject in ids else
             "DENY_HOLD" if subject in roster["keys"] else "DENY_UNKNOWN")
    return {"schema_version":"9.2.0","handoff_sha256":source["origin"]["expected_handoff_pin"],
            "rotation_head_sha256":digest,"rotation_event_count":revision,
            "current_roster_sha256":remote._digest(rotation.generation.ROSTER_DOMAIN,roster),
            "oversight_roster_sha256":source["oversight_pin"],
            "retirement_sha256":hashlib.sha256(registry._canonical(
                {"ids":ids,"keys":keys,"organizations":orgs})).hexdigest(),
            "previous_review_sha256":head,"previous_review_count":count,
            "subject_authority_id":subject,"requested_action":"ACTIVATE_AUTHORITY",
            "challenge_sha256":nonce,"verdict":verdict,"authorization_granted":False,
            "quarantine_required":True}


def _check(event,source,history,upstream,head,count,last,used):
    if type(event) is not dict or set(event)!={"claim","current_signatures","oversight_signatures"}:
        raise ValueError("invalid authority review")
    c=event["claim"]
    revision,nonce=c["rotation_event_count"],c["challenge_sha256"]
    if (type(revision) is not int or revision<last or revision not in history
            or not remote._hex(nonce) or nonce in used|upstream
            or registry._canonical(c)!=registry._canonical(
                _claim(source,history,revision,head,count,nonce,c["subject_authority_id"]))):
        raise ValueError("authority review rollback, replay or binding mismatch")
    roster=history[revision][1]
    raw=registry._canonical(c)
    evidence._quorum(roster,event["current_signatures"],CLAIM_DOMAIN,raw)
    evidence._quorum(source["oversight"],event["oversight_signatures"],CLAIM_DOMAIN,raw,
                     roster["keys"].values(),roster["organizations"].values())
    used.add(nonce)
    return revision


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    if actual!=OBJECTS or conn.execute("SELECT COUNT(*) FROM authority_activation").fetchone()[0]:
        raise ValueError("managed authority fence mismatch")


def _empty(conn):
    # Reject even extra internal schema objects other than SQLite's own objects.
    return conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is None


def _open(path,write,*,genesis=False):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if _empty(conn) and genesis:
            if write:
                for sql in OBJECTS.values():
                    conn.execute(sql)
            else:
                return conn
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,head,count,source,history,upstream):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid authority review anchors")
    if _empty(conn) and count==0 and head==GENESIS:
        return 0,set()
    _schema(conn)
    previous,actual,last=GENESIS,0,0
    used=set()
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
            "FROM authority_reviews ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("authority review chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical authority review")
        last=_check(event,source,history,upstream,previous,actual,last,used)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent authority review terminal mismatch")
    return last,used


def prepare_authority_review(path,head,count,source,subject,nonce):
    conn=None
    try:
        source=copy.deepcopy(source)
        history,upstream=_capture(path,source)
        genesis=type(count) is int and count==0 and head==GENESIS
        if genesis and not Path(path).exists():
            last,used=0,set()
        else:
            conn=_open(path,False,genesis=genesis)
            last,used=_scan(conn,head,count,source,history,upstream)
        if (count>=MAX_EVENTS or source["count"]<last or not remote._hex(nonce)
                or nonce in used|upstream):
            raise ValueError("authority review stale or replayed")
        return _deny("current authority review prepared hold",authority_review_prepared=True,
                     claim=_claim(source,history,source["count"],head,count,nonce,subject))
    except ERRORS:
        return _deny("authority review preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_authority_review(path,head,count,source,subject,nonce,current_signatures,oversight_signatures):
    conn=None
    try:
        source,current_signatures,oversight_signatures=copy.deepcopy((source,current_signatures,oversight_signatures))
        history,upstream=_capture(path,source)
        genesis=type(count) is int and count==0 and head==GENESIS
        conn=_open(path,True,genesis=genesis)
        last,used=_scan(conn,head,count,source,history,upstream)
        if count>=MAX_EVENTS:
            raise ValueError("authority review capacity")
        c=_claim(source,history,source["count"],head,count,nonce,subject)
        event={"claim":c,"current_signatures":current_signatures,"oversight_signatures":oversight_signatures}
        _check(event,source,history,upstream,head,count,last,used)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("authority review size")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO authority_reviews VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("authority denial review committed hold",authority_lock_valid=True,
                     authority_review_recorded=True,current_quorum_review_valid=True,
                     managed_authority_activation_fenced=True,verdict=c["verdict"],
                     review_head_sha256=terminal,review_event_count=count+1,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("authority review unconfirmed; activation denied")
    finally:
        if conn is not None:
            conn.close()


def audit_authority_lock(path,head,count,source):
    conn=None
    try:
        source=copy.deepcopy(source)
        history,upstream=_capture(path,source)
        if type(count) is not int or count<1:
            raise ValueError("empty authority review journal")
        conn=_open(path,False)
        last,used=_scan(conn,head,count,source,history,upstream)
        return _deny("historical authority reviews audited hold",authority_lock_valid=True,
                     managed_authority_activation_fenced=True,source_current=last==source["count"],
                     review_head_sha256=head,review_event_count=count,
                     consumed_review_challenges=len(used),
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("authority review audit denied")
    finally:
        if conn is not None:
            conn.close()
