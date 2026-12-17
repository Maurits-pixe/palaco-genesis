#!/usr/bin/env python3
"""v9.1 historical rotation of the v9.0 handoff witness roster; HOLD only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("generation_v90",
    Path(__file__).with_name("rfc3161_runtime_generation_handoff.py"))
generation=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(generation)
remote,registry,evidence=generation.remote,generation.registry,generation.evidence
ERRORS=generation.ERRORS
DOMAIN=b"PALACO-RUNTIME-TRUST-ROTATION-V9.1\x00"
OVERSIGHT_DOMAIN=b"PALACO-RUNTIME-ROTATION-OVERSIGHT-V9.1\x00"
CLAIM_DOMAIN=b"PALACO-RUNTIME-ROTATION-CLAIM-V9.1\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=4,65536
ORIGIN_FIELDS={"path","expected_handoff_pin","old","new","witnesses","witness_pin","nonce"}
TABLE="CREATE TABLE runtime_trust_rotations(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 4), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER trust_rotation_no_"+op.lower()+" BEFORE "+op+
        " ON runtime_trust_rotations BEGIN SELECT RAISE(ABORT, 'immutable rotation evidence'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**generation._deny(reason),"runtime_rotation_valid":False,
            "runtime_rotation_prepared":False,"runtime_rotation_recorded":False,
            "rotated_witness_authority_activated":False,**fields}


def _roster(roster):
    if (type(roster) is not dict or set(roster)!={"keys","organizations","revoked"}
            or type(roster["keys"]) is not dict or type(roster["organizations"]) is not dict
            or type(roster["revoked"]) is not list or not 2<=len(roster["keys"])<=8
            or len(roster["revoked"])>64 or set(roster["keys"])!=set(roster["organizations"])
            or any(type(x) is not str or not registry.ID.fullmatch(x) for x in
                   list(roster["keys"])+roster["revoked"]+list(roster["organizations"].values()))
            or any(not remote._hex(x) for x in roster["keys"].values())
            or roster["revoked"]!=sorted(set(roster["revoked"]))
            or set(roster["keys"]).intersection(roster["revoked"])
            or len(set(roster["keys"].values()))!=len(roster["keys"])
            or len(set(roster["organizations"].values()))!=len(roster["keys"])):
        raise ValueError("invalid bounded roster")
    return set(roster["keys"]),set(roster["keys"].values()),set(roster["organizations"].values())


def _origin(path,o,oversight,pin):
    if type(o) is not dict or set(o)!=ORIGIN_FIELDS:
        raise ValueError("invalid generation origin")
    generation._separate(path,o["old"],o["new"])
    evidence._separate(path,o["path"])
    c,keys,orgs,context=generation._proposal(o["path"],o["old"],o["new"],
        o["witnesses"],o["witness_pin"],o["nonce"],include_context=True)
    conn=sqlite3.connect(Path(o["path"]).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        generation._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                          "FROM runtime_generation_handoff LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid handoff origin")
        _,raw,digest=rows[0]
        if (not remote._hex(o["expected_handoff_pin"]) or digest!=o["expected_handoff_pin"]
                or hashlib.sha256(generation.DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent handoff pin mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(c)):
            raise ValueError("handoff claim mismatch")
        evidence._quorum(o["witnesses"],e["signatures"],generation.CLAIM_DOMAIN,
                         registry._canonical(c),keys,orgs)
    finally:
        conn.close()
    ids=set(context["ids"])
    used=set(context["used"])|{o["nonce"]}
    ai,ak,ao=_roster(o["witnesses"])
    oi,ok,oo=_roster(oversight)
    ids.update(ai|set(o["witnesses"]["revoked"]))
    keys.update(ak)
    orgs.update(ao)
    if (not remote._hex(pin) or remote._digest(OVERSIGHT_DOMAIN,oversight)!=pin
            or (oi|set(oversight["revoked"])).intersection(ids)
            or ok.intersection(keys) or oo.intersection(orgs)):
        raise ValueError("oversight not independent")
    return {"roster":o["witnesses"],"ids":ids|oi|set(oversight["revoked"]),
            "keys":keys|ok,"orgs":orgs|oo,"used":used,
            "retired_ids":set(o["witnesses"]["revoked"]),"retired_keys":set(),
            "retired_orgs":set()}


def _proposal(state,new,origin,oversight_pin,head,count,nonce):
    ni,nk,no=_roster(new)
    old=state["roster"]
    oi,ok,oo=_roster(old)
    retired=state["retired_ids"]|oi
    if (ni.intersection(state["ids"]) or nk.intersection(state["keys"])
            or no.intersection(state["orgs"]) or set(new["revoked"])!=retired
            or not remote._hex(nonce) or nonce in state["used"]):
        raise ValueError("historical identity, key, organization or challenge reuse")
    claim={"schema_version":"9.1.0","handoff_sha256":origin["expected_handoff_pin"],
           "previous_rotation_sha256":head,"previous_rotation_count":count,
           "rotation_revision":count+1,"old_roster_sha256":remote._digest(generation.ROSTER_DOMAIN,old),
           "new_roster_sha256":remote._digest(generation.ROSTER_DOMAIN,new),
           "oversight_roster_sha256":oversight_pin,"challenge_sha256":nonce,
           "retired_ids":sorted(retired),"retired_keys":sorted(state["retired_keys"]|ok),
           "retired_organizations":sorted(state["retired_orgs"]|oo),
           "authorization_granted":False,"quarantine_required":True}
    return claim


def _check(event,state,origin,oversight,pin,head,count):
    if (type(event) is not dict or set(event)!={"new_roster","claim","old_signatures",
                                                "new_signatures","oversight_signatures"}):
        raise ValueError("invalid rotation envelope")
    new=event["new_roster"]
    nonce=event["claim"]["challenge_sha256"]
    c=_proposal(state,new,origin,pin,head,count,nonce)
    if registry._canonical(event["claim"])!=registry._canonical(c):
        raise ValueError("rotation claim mismatch")
    raw=registry._canonical(c)
    for roster,field in ((state["roster"],"old_signatures"),(new,"new_signatures"),
                         (oversight,"oversight_signatures")):
        evidence._quorum(roster,event[field],CLAIM_DOMAIN,raw)
    ni,nk,no=_roster(new)
    state["roster"]=new
    state["ids"].update(ni)
    state["keys"].update(nk)
    state["orgs"].update(no)
    state["used"].add(nonce)
    state["retired_ids"]=set(c["retired_ids"])
    state["retired_keys"]=set(c["retired_keys"])
    state["retired_orgs"]=set(c["retired_organizations"])


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"runtime_trust_rotations":TABLE}
    expected.update({"trust_rotation_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("rotation schema mismatch")


def _open(path,write):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if write and not conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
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


def _scan(conn,head,count,state,origin,oversight,pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid rotation anchors")
    previous,actual=GENESIS,0
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
            "FROM runtime_trust_rotations ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("rotation chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical rotation")
        _check(event,state,origin,oversight,pin,previous,actual)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent rotation anchor mismatch")
    return state


def prepare_runtime_rotation(path,head,count,origin,oversight,oversight_pin,new_roster,nonce):
    conn=None
    try:
        origin,oversight,new_roster=copy.deepcopy((origin,oversight,new_roster))
        state=_origin(path,origin,oversight,oversight_pin)
        if not (type(count) is int and count==0 and head==GENESIS and not Path(path).exists()):
            conn=_open(path,False)
            _scan(conn,head,count,state,origin,oversight,oversight_pin)
        if count>=MAX_EVENTS:
            raise ValueError("rotation capacity")
        c=_proposal(state,new_roster,origin,oversight_pin,head,count,nonce)
        return _deny("runtime rotation prepared hold",runtime_rotation_prepared=True,claim=c)
    except ERRORS:
        return _deny("runtime rotation preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_runtime_rotation(path,head,count,origin,oversight,oversight_pin,new_roster,nonce,
                            old_signatures,new_signatures,oversight_signatures):
    conn=None
    try:
        origin,oversight,new_roster,old_signatures,new_signatures,oversight_signatures=copy.deepcopy(
            (origin,oversight,new_roster,old_signatures,new_signatures,oversight_signatures))
        state=_origin(path,origin,oversight,oversight_pin)
        conn=_open(path,True)
        _scan(conn,head,count,state,origin,oversight,oversight_pin)
        if count>=MAX_EVENTS:
            raise ValueError("rotation capacity")
        event={"new_roster":new_roster,"claim":_proposal(state,new_roster,origin,oversight_pin,head,count,nonce),
               "old_signatures":old_signatures,"new_signatures":new_signatures,
               "oversight_signatures":oversight_signatures}
        _check(event,state,origin,oversight,oversight_pin,head,count)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("rotation capacity")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO runtime_trust_rotations VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _result(state,terminal,count+1,runtime_rotation_recorded=True)
    except ERRORS:
        return _deny("runtime rotation commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _result(state,head,count,**fields):
    return _deny("runtime trust rotation verified hold",runtime_rotation_valid=True,
                 current_review_roster_sha256=remote._digest(generation.ROSTER_DOMAIN,state["roster"]),
                 retired_witness_ids=sorted(state["retired_ids"]),
                 retired_witness_keys=sorted(state["retired_keys"]),
                 rotation_head_sha256=head,rotation_event_count=count,
                 handoff_quarantine_active=True,temporal_quarantine_active=True,**fields)


def audit_runtime_rotation(path,head,count,origin,oversight,oversight_pin):
    conn=None
    try:
        origin,oversight=copy.deepcopy((origin,oversight))
        state=_origin(path,origin,oversight,oversight_pin)
        if type(count) is not int or count<1:
            raise ValueError("empty rotation journal")
        conn=_open(path,False)
        _scan(conn,head,count,state,origin,oversight,oversight_pin)
        return _result(state,head,count)
    except ERRORS:
        return _deny("runtime rotation audit denied")
    finally:
        if conn is not None:
            conn.close()
