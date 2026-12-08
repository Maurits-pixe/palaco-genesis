#!/usr/bin/env python3
"""v9.4 durable local federation conflict continuity, denial only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("federation_v93",
    Path(__file__).with_name("rfc3161_authority_federation_checkpoint.py"))
federation=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(federation)
rotation,remote,registry,evidence=federation.rotation,federation.remote,federation.registry,federation.evidence
ERRORS=federation.ERRORS
DOMAIN=b"PALACO-AUTHORITY-FEDERATION-CONTINUITY-V9.4\x00"
ROSTER_DOMAIN=b"PALACO-FEDERATION-CONTINUITY-WITNESSES-V9.4\x00"
CLAIM_DOMAIN=b"PALACO-FEDERATION-CONTINUITY-CLAIM-V9.4\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=4,131072
TABLE="CREATE TABLE federation_continuity(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 4), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER federation_continuity_no_"+op.lower()+" BEFORE "+op+
        " ON federation_continuity BEGIN SELECT RAISE(ABORT, 'immutable federation history'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**federation._deny(reason),"federation_continuity_valid":False,
            "continuity_claim_prepared":False,"continuity_checkpoint_recorded":False,
            "historical_rotation_conflict":False,"historical_review_divergence":False,
            "external_conflict_propagation_proven":False,**fields}


def _state():
    return {"policy":None,"rotation":{},"review":{},"ids":set(),"keys":set(),"orgs":set(),
            "upstream":set(),"checkpoint_nonces":set(),"continuity_nonces":set(),
            "pins":set(),"retired_ids":set(),"retired_keys":set(),"retired_organizations":set(),
            "fork":False,"divergence":False,"frozen":False}


def _source(path,pin,sources,witnesses,witness_pin):
    if (type(sources) is not dict or not 1<=len(sources)<=MAX_EVENTS
            or not remote._hex(pin) or pin not in sources):
        raise ValueError("missing independently pinned checkpoint source")
    s=sources[pin]
    if type(s) is not dict or set(s)!={"path","left","right","nonce"}:
        raise ValueError("invalid checkpoint descriptor")
    evidence._separate(path,s["path"])
    federation._separate(path,s["left"],s["right"])
    c,keys,orgs,ctx=federation._proposal(s["path"],s["left"],s["right"],
                                        witnesses,witness_pin,s["nonce"],include_context=True)
    conn=sqlite3.connect(Path(s["path"]).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        federation._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                          "FROM authority_federation_checkpoint LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid checkpoint row")
        _,raw,digest=rows[0]
        if digest!=pin or hashlib.sha256(federation.DOMAIN+raw).hexdigest()!=pin:
            raise ValueError("independent checkpoint digest mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(c)):
            raise ValueError("checkpoint claim mismatch")
        evidence._quorum(witnesses,e["signatures"],federation.CLAIM_DOMAIN,
                         registry._canonical(c),keys,orgs)
    finally:
        conn.close()
    ctx["ids"].update(witnesses["keys"])
    ctx["ids"].update(witnesses["revoked"])
    ctx["keys"].update(witnesses["keys"].values())
    ctx["orgs"].update(witnesses["organizations"].values())
    return e,ctx


def _advance(state,event,ctx,pin,overseers,overseer_pin):
    c=event["claim"]
    nonce=c["challenge_sha256"]
    policy=(c["handoff_sha256"],c["policy_sha256"],c["federation_roster_sha256"])
    if (pin in state["pins"] or (state["policy"] is not None and policy!=state["policy"])
            or nonce in state["upstream"]|state["checkpoint_nonces"]|state["continuity_nonces"]
            or ctx["used"].intersection(state["checkpoint_nonces"]|state["continuity_nonces"])):
        raise ValueError("checkpoint replay, role collision or policy mismatch")
    n=copy.deepcopy(state)
    n["policy"]=policy
    for field,flag in (("rotation","fork"),("review","divergence")):
        for heads in ctx[field]:
            for seq,digest in heads.items():
                values=n[field].setdefault(seq,set())
                values.add(digest)
                n[flag] |= len(values)>1
    n["fork"] |= c["rotation_fork_detected"]
    n["divergence"] |= c["review_divergence_detected"]
    n["frozen"] |= c["federation_conflict_frozen"] or n["fork"] or n["divergence"]
    for k in ("retired_ids","retired_keys","retired_organizations"):
        n[k].update(c[k])
    for k in ("ids","keys","orgs"):
        n[k].update(ctx[k])
    n["upstream"].update(ctx["used"])
    n["checkpoint_nonces"].add(nonce)
    n["pins"].add(pin)
    oi,ok,oo=rotation._roster(overseers)
    if (not remote._hex(overseer_pin) or remote._digest(ROSTER_DOMAIN,overseers)!=overseer_pin
            or (oi|set(overseers["revoked"])).intersection(n["ids"])
            or ok.intersection(n["keys"]) or oo.intersection(n["orgs"])):
        raise ValueError("independent continuity witnesses required")
    return n


def _claim(state,pin,head,count,overseer_pin,nonce):
    if (not remote._hex(nonce)
            or nonce in state["upstream"]|state["checkpoint_nonces"]|state["continuity_nonces"]):
        raise ValueError("continuity challenge replay")
    return {"schema_version":"9.4.0","checkpoint_sha256":pin,
            "handoff_sha256":state["policy"][0],"policy_sha256":state["policy"][1],
            "federation_roster_sha256":state["policy"][2],"continuity_roster_sha256":overseer_pin,
            "previous_continuity_sha256":head,"previous_continuity_count":count,
            "historical_rotation_conflict":state["fork"],"historical_review_divergence":state["divergence"],
            "federation_conflict_frozen":state["frozen"],"challenge_sha256":nonce,
            "retired_ids":sorted(state["retired_ids"]),"retired_keys":sorted(state["retired_keys"]),
            "retired_organizations":sorted(state["retired_organizations"]),
            "authorization_granted":False,"quarantine_required":True}


def _check(event,state,path,sources,witnesses,witness_pin,overseers,overseer_pin,head,count):
    if type(event) is not dict or set(event)!={"checkpoint","checkpoint_sha256","claim","signatures"}:
        raise ValueError("invalid continuity envelope")
    pin=event["checkpoint_sha256"]
    e,ctx=_source(path,pin,sources,witnesses,witness_pin)
    if registry._canonical(event["checkpoint"])!=registry._canonical(e):
        raise ValueError("embedded checkpoint mismatch")
    state=_advance(state,e,ctx,pin,overseers,overseer_pin)
    nonce=event["claim"]["challenge_sha256"]
    c=_claim(state,pin,head,count,overseer_pin,nonce)
    if registry._canonical(event["claim"])!=registry._canonical(c):
        raise ValueError("continuity claim mismatch")
    evidence._quorum(overseers,event["signatures"],CLAIM_DOMAIN,registry._canonical(c),
                     state["keys"],state["orgs"])
    state["continuity_nonces"].add(nonce)
    return state


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"federation_continuity":TABLE}
    expected.update({"federation_continuity_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("continuity schema mismatch")


def _empty(conn):
    return conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is None


def _open(path,write,genesis=False):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if genesis and _empty(conn):
            if not write:
                return conn
            conn.execute(TABLE)
            for sql in FENCES.values():
                conn.execute(sql)
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid external continuity anchor")
    state=_state()
    if count==0 and head==GENESIS and _empty(conn):
        return state
    _schema(conn)
    previous,actual=GENESIS,0
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=131072 THEN raw ELSE NULL END,digest "
            "FROM federation_continuity ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("continuity chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical continuity event")
        state=_check(event,state,path,sources,witnesses,witness_pin,overseers,overseer_pin,previous,actual)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent continuity terminal mismatch")
    return state


def prepare_federation_continuity(path,head,count,sources,checkpoint_pin,witnesses,witness_pin,
                                  overseers,overseer_pin,nonce):
    conn=None
    try:
        sources,witnesses,overseers=copy.deepcopy((sources,witnesses,overseers))
        genesis=type(count) is int and count==0 and head==GENESIS
        if genesis and not Path(path).exists():
            state=_state()
        else:
            conn=_open(path,False,genesis)
            state=_scan(conn,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
        if count>=MAX_EVENTS:
            raise ValueError("continuity capacity")
        e,ctx=_source(path,checkpoint_pin,sources,witnesses,witness_pin)
        state=_advance(state,e,ctx,checkpoint_pin,overseers,overseer_pin)
        c=_claim(state,checkpoint_pin,head,count,overseer_pin,nonce)
        return _deny("federation continuity prepared hold",continuity_claim_prepared=True,claim=c)
    except ERRORS:
        return _deny("federation continuity preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_federation_continuity(path,head,count,sources,checkpoint_pin,witnesses,witness_pin,
                                 overseers,overseer_pin,nonce,signatures):
    conn=None
    try:
        sources,witnesses,overseers,signatures=copy.deepcopy((sources,witnesses,overseers,signatures))
        genesis=type(count) is int and count==0 and head==GENESIS
        # Resolve and check the new source before opening a possible new target.
        e,ctx=_source(path,checkpoint_pin,sources,witnesses,witness_pin)
        conn=_open(path,True,genesis)
        state=_scan(conn,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
        if count>=MAX_EVENTS:
            raise ValueError("continuity capacity")
        state=_advance(state,e,ctx,checkpoint_pin,overseers,overseer_pin)
        c=_claim(state,checkpoint_pin,head,count,overseer_pin,nonce)
        evidence._quorum(overseers,signatures,CLAIM_DOMAIN,registry._canonical(c),state["keys"],state["orgs"])
        state["continuity_nonces"].add(nonce)
        event={"checkpoint":e,"checkpoint_sha256":checkpoint_pin,"claim":c,"signatures":signatures}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("continuity event capacity")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO federation_continuity VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _result(state,terminal,count+1,continuity_checkpoint_recorded=True)
    except ERRORS:
        return _deny("federation continuity commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _result(state,head,count,**fields):
    return _deny("federation continuity verified hold",federation_continuity_valid=True,
                 historical_rotation_conflict=state["fork"],historical_review_divergence=state["divergence"],
                 federation_conflict_frozen=state["frozen"],retired_ids=sorted(state["retired_ids"]),
                 retired_keys=sorted(state["retired_keys"]),retired_organizations=sorted(state["retired_organizations"]),
                 continuity_head_sha256=head,continuity_event_count=count,
                 handoff_quarantine_active=True,temporal_quarantine_active=True,**fields)


def audit_federation_continuity(path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin):
    conn=None
    try:
        sources,witnesses,overseers=copy.deepcopy((sources,witnesses,overseers))
        if type(count) is not int or count<1:
            raise ValueError("empty continuity history")
        conn=_open(path,False)
        state=_scan(conn,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
        return _result(state,head,count)
    except ERRORS:
        return _deny("federation continuity audit denied")
    finally:
        if conn is not None:
            conn.close()
