#!/usr/bin/env python3
"""v8.4 independently witnessed cross-registry checkpoint, no activation."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("successor_v83",
    Path(__file__).with_name("rfc3161_unique_sender_successor_registry.py"))
successor=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(successor)
remote,registry,evidence=successor.remote,successor.registry,successor.evidence
ERRORS=successor.ERRORS
DOMAIN=b"PALACO-SUCCESSOR-CROSS-REGISTRY-CHECKPOINT-V8.4\x00"
VIEW_DOMAIN=b"PALACO-SUCCESSOR-REGISTRY-VIEW-V8.4\x00"
ROSTER_DOMAIN=b"PALACO-SUCCESSOR-CHECKPOINT-WITNESSES-V8.4\x00"
CLAIM_DOMAIN=b"PALACO-SUCCESSOR-CHECKPOINT-CLAIM-V8.4\x00"
MAX_BYTES=140*1024*1024
TABLE="CREATE TABLE successor_checkpoint(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER successor_checkpoint_"+op.lower()+" BEFORE "+op+
        " ON successor_checkpoint BEGIN SELECT RAISE(ABORT, 'sealed successor checkpoint'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**successor._deny(reason),"cross_registry_comparison_valid":False,
            "independent_successor_checkpoint_valid":False,"successor_checkpoint_recorded":False,
            "cross_registry_conflict":False,"signed_history_divergence":False,
            "distributed_enforcement_proven":False,**fields}


def _replay(view,origin,registrars,pin):
    if (type(view) is not dict or set(view)!={"head","count","events"}
            or not remote._hex(view["head"]) or type(view["count"]) is not int
            or not 1<=view["count"]<=2 or type(view["events"]) is not list
            or len(view["events"])!=view["count"]):
        raise ValueError("invalid pinned registry view")
    previous,prior=successor.GENESIS,None
    heads,identities=[],[]
    ids,keys,orgs,used=set(),set(),set(),set()
    for seq,event in enumerate(view["events"],1):
        raw=registry._canonical(event)
        if not 1<=len(raw)<=successor.MAX_BYTES:
            raise ValueError("view event capacity")
        prior=successor._check(event,origin,registrars,pin,previous,seq-1,prior)
        identity,ei,ek,eo,eu,an,rn=prior
        ids.update(ei)
        keys.update(ek)
        orgs.update(eo)
        used.update(eu|{an,rn})
        previous=successor._hash(previous,seq,raw)
        heads.append(previous)
        identities.append(identity)
    if previous!=view["head"]:
        raise ValueError("view terminal mismatch")
    ids.update(registrars["keys"])
    keys.update(registrars["keys"].values())
    orgs.update(registrars["organizations"].values())
    return heads,identities,ids,keys,orgs,used


def _capture(view,origin,registrars,pin):
    if type(view) is not dict or set(view)!={"path","head","count"}:
        raise ValueError("invalid source descriptor")
    successor.archive.replica.handoff._separate(view["path"],origin["config"]["publication_inputs"])
    conn=successor._open(view["path"],False)
    try:
        successor._scan(conn,view["head"],view["count"],origin,registrars,pin)
        events=[]
        for (raw,) in conn.execute(
                "SELECT CASE WHEN length(raw)<=35651584 THEN raw ELSE NULL END FROM successor_registry ORDER BY seq"):
            if type(raw) is not bytes or len(events)>=2:
                raise ValueError("invalid source event")
            events.append(json.loads(raw))
        result={"head":view["head"],"count":view["count"],"events":events}
        _replay(result,origin,registrars,pin)
        return result
    finally:
        conn.close()


def _views(left,right,origin,registrars,pin):
    evidence._separate(left["path"],right["path"])
    return sorted([_capture(left,origin,registrars,pin),_capture(right,origin,registrars,pin)],
                  key=lambda v:remote._digest(VIEW_DOMAIN,v))


def _compare(views,origin,registrars,pin):
    if (type(views) is not list or len(views)!=2
            or not remote._hex(pin) or remote._digest(successor.ROSTER_DOMAIN,registrars)!=pin
            or views!=sorted(views,key=lambda v:remote._digest(VIEW_DOMAIN,v))):
        raise ValueError("invalid comparison envelope")
    a,b=(_replay(v,origin,registrars,pin) for v in views)
    divergence=any(x!=y for x,y in zip(a[0],b[0]))
    conflict=len(set(a[1]+b[1]))>1
    frozen=any(v["count"]==2 for v in views) or conflict or divergence
    return conflict,divergence,frozen,a,b


def _claim(views,origin,registrar_pin,witness_pin,nonce,conflict,divergence,frozen):
    return {"schema_version":"8.4.0","sender_head_sha256":origin["head"],
            "closure_sha256":origin["closure_pin"],"registrar_roster_sha256":registrar_pin,
            "checkpoint_roster_sha256":witness_pin,
            "views_sha256":[remote._digest(VIEW_DOMAIN,v) for v in views],
            "cross_registry_conflict":conflict,"signed_history_divergence":divergence,
            "successor_registry_frozen":frozen,"challenge_sha256":nonce,"quarantine_required":True}


def _verify(event,origin,registrars,registrar_pin,witnesses,witness_pin):
    if (type(event) is not dict or set(event)!={"views","claim","signatures"}
            or not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin):
        raise ValueError("invalid checkpoint envelope")
    views=event["views"]
    conflict,divergence,frozen,a,b=_compare(views,origin,registrars,registrar_pin)
    nonce=event["claim"]["challenge_sha256"]
    if (not remote._hex(nonce) or nonce in a[5]|b[5]
            or set(witnesses["keys"]).intersection(a[2]|b[2])
            or registry._canonical(event["claim"])!=registry._canonical(
                _claim(views,origin,registrar_pin,witness_pin,nonce,conflict,divergence,frozen))):
        raise ValueError("checkpoint role, replay or binding mismatch")
    evidence._quorum(witnesses,event["signatures"],CLAIM_DOMAIN,
                     registry._canonical(event["claim"]),a[3]|b[3],a[4]|b[4])
    return conflict,divergence,frozen


def prepare_successor_checkpoint(left,right,origin,registrars,registrar_pin):
    try:
        left,right,origin,registrars=copy.deepcopy((left,right,origin,registrars))
        views=_views(left,right,origin,registrars,registrar_pin)
        conflict,divergence,frozen,_,_=_compare(views,origin,registrars,registrar_pin)
        return _deny("successor views compared hold",cross_registry_comparison_valid=True,
                     cross_registry_conflict=conflict,signed_history_divergence=divergence,
                     successor_registry_frozen=frozen,handoff_quarantine_active=True,views=views)
    except ERRORS:
        return _deny("successor comparison denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"successor_checkpoint":TABLE}
    expected.update({"successor_checkpoint_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("checkpoint schema mismatch")


def record_successor_checkpoint(path,left,right,origin,registrars,registrar_pin,
                                witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        left,right,origin,registrars,witnesses,signatures=copy.deepcopy(
            (left,right,origin,registrars,witnesses,signatures))
        successor.archive.replica.handoff._separate(path,origin["config"]["publication_inputs"])
        for v in (left,right):
            evidence._separate(path,v["path"])
        views=_views(left,right,origin,registrars,registrar_pin)
        conflict,divergence,frozen,_,_=_compare(views,origin,registrars,registrar_pin)
        event={"views":views,"claim":_claim(views,origin,registrar_pin,witness_pin,nonce,
                                          conflict,divergence,frozen),"signatures":signatures}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("checkpoint capacity")
        _verify(event,origin,registrars,registrar_pin,witnesses,witness_pin)
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            raise ValueError("checkpoint already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO successor_checkpoint VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("successor checkpoint recorded hold",cross_registry_comparison_valid=True,
                     independent_successor_checkpoint_valid=True,successor_checkpoint_recorded=True,
                     cross_registry_conflict=conflict,signed_history_divergence=divergence,
                     successor_registry_frozen=frozen,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,checkpoint_sha256=digest)
    except ERRORS:
        return _deny("successor checkpoint recording unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_successor_checkpoint(path,expected_checkpoint_pin,origin,registrars,registrar_pin,
                               witnesses,witness_pin):
    conn=None
    try:
        origin,registrars,witnesses=copy.deepcopy((origin,registrars,witnesses))
        successor.archive.replica.handoff._separate(path,origin["config"]["publication_inputs"])
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=146800640 THEN raw ELSE NULL END,digest "
                          "FROM successor_checkpoint LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid checkpoint row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_checkpoint_pin) or digest!=expected_checkpoint_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent checkpoint pin mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical checkpoint")
        conflict,divergence,frozen=_verify(event,origin,registrars,registrar_pin,witnesses,witness_pin)
        return _deny("successor checkpoint audited hold",cross_registry_comparison_valid=True,
                     independent_successor_checkpoint_valid=True,cross_registry_conflict=conflict,
                     signed_history_divergence=divergence,successor_registry_frozen=frozen,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,checkpoint_sha256=digest)
    except ERRORS:
        return _deny("successor checkpoint audit denied")
    finally:
        if conn is not None:
            conn.close()
