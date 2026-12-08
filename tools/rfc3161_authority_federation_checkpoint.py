#!/usr/bin/env python3
"""v9.3 independently signed comparison of local authority histories; HOLD only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("lock_v92",
    Path(__file__).with_name("rfc3161_runtime_authority_lock.py"))
lock=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lock)
rotation,remote,registry,evidence=lock.rotation,lock.remote,lock.registry,lock.evidence
ERRORS=lock.ERRORS
DOMAIN=b"PALACO-AUTHORITY-FEDERATION-CHECKPOINT-V9.3\x00"
ROSTER_DOMAIN=b"PALACO-AUTHORITY-FEDERATION-WITNESSES-V9.3\x00"
CLAIM_DOMAIN=b"PALACO-AUTHORITY-FEDERATION-CLAIM-V9.3\x00"
MAX_BYTES=65536
FIELDS={"path","head","count","source"}
TABLE="CREATE TABLE authority_federation_checkpoint(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER federation_no_"+op.lower()+" BEFORE "+op+
        " ON authority_federation_checkpoint BEGIN SELECT RAISE(ABORT, 'sealed federation checkpoint'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**lock._deny(reason),"federation_checkpoint_valid":False,
            "federation_checkpoint_prepared":False,"federation_checkpoint_recorded":False,
            "rotation_fork_detected":False,"review_divergence_detected":False,
            "federation_conflict_frozen":False,"global_authority_consensus_proven":False,**fields}


def _policy(s):
    return {"handoff_sha256":s["origin"]["expected_handoff_pin"],
            "origin_roster_sha256":s["origin"]["witness_pin"],
            "oversight":s["oversight"],"oversight_pin":s["oversight_pin"]}


def _separate(path,a,b):
    if any(type(x) is not dict or set(x)!=FIELDS for x in (a,b)):
        raise ValueError("invalid federation view")
    for x in (a,b):
        s=x["source"]
        for y in (path,x["path"]):
            evidence._separate(y,s["path"])
            rotation.generation._separate(y,s["origin"]["old"],s["origin"]["new"])
            evidence._separate(y,s["origin"]["path"])
        evidence._separate(path,x["path"])
    for x in (a["path"],a["source"]["path"]):
        for y in (b["path"],b["source"]["path"]):
            evidence._separate(x,y)
    for x,y in ((a,b),(b,a)):
        for p in (x["path"],x["source"]["path"]):
            s=y["source"]
            evidence._separate(p,s["origin"]["path"])
            rotation.generation._separate(p,s["origin"]["old"],s["origin"]["new"])


def _capture(view):
    if (type(view) is not dict or set(view)!=FIELDS or type(view["count"]) is not int
            or not 1<=view["count"]<=lock.MAX_EVENTS or not remote._hex(view["head"])):
        raise ValueError("invalid pinned authority review")
    s=view["source"]
    history,upstream=lock._capture(view["path"],s)
    conn=lock._open(view["path"],False)
    try:
        last,used=lock._scan(conn,view["head"],view["count"],s,history,upstream)
        if last!=s["count"]:
            raise ValueError("authority view not current")
        review_heads=dict(conn.execute("SELECT seq,digest FROM authority_reviews ORDER BY seq"))
    finally:
        conn.close()
    # Full pinned rotation replay gives all upstream and historical role sets.
    state=rotation._origin(s["path"],s["origin"],s["oversight"],s["oversight_pin"])
    conn=rotation._open(s["path"],False)
    try:
        rotation._scan(conn,s["head"],s["count"],state,s["origin"],s["oversight"],s["oversight_pin"])
    finally:
        conn.close()
    if state["used"]!=upstream or registry._canonical(state["roster"])!=registry._canonical(history[s["count"]][1]):
        raise ValueError("rotation context mismatch")
    summary={"rotation_head_sha256":s["head"],"rotation_event_count":s["count"],
             "review_head_sha256":view["head"],"review_event_count":view["count"],
             "current_roster_sha256":remote._digest(rotation.generation.ROSTER_DOMAIN,state["roster"]),
             "retired_ids":sorted(state["retired_ids"]),"retired_keys":sorted(state["retired_keys"]),
             "retired_organizations":sorted(state["retired_orgs"]),
             "review_challenges_sha256":hashlib.sha256(registry._canonical(sorted(used))).hexdigest()}
    return summary,history,review_heads,state,used


def _compare(a,b):
    sa,ha,ra,sta,ua=a
    sb,hb,rb,stb,ub=b
    fork=any(ha[i][0]!=hb[i][0] for i in set(ha)&set(hb))
    divergent=any(ra[i]!=rb[i] for i in set(ra)&set(rb))
    ids=sorted(sta["retired_ids"]|stb["retired_ids"])
    keys=sorted(sta["retired_keys"]|stb["retired_keys"])
    orgs=sorted(sta["retired_orgs"]|stb["retired_orgs"])
    # A branch's active identities cannot be treated as globally current if retired
    # by the other view. A simple valid prefix extension is not a fork.
    frozen=fork or divergent
    return {"rotation_fork_detected":fork,"review_divergence_detected":divergent,
            "federation_conflict_frozen":frozen,"retired_ids":ids,"retired_keys":keys,
            "retired_organizations":orgs}


def _proposal(path,left,right,witnesses,witness_pin,nonce,*,include_context=False):
    _separate(path,left,right)
    p=_policy(left["source"])
    if registry._canonical(p)!=registry._canonical(_policy(right["source"])):
        raise ValueError("incompatible federation origin")
    a,b=_capture(left),_capture(right)
    comparison=_compare(a,b)
    ids=a[3]["ids"]|b[3]["ids"]
    keys=a[3]["keys"]|b[3]["keys"]
    orgs=a[3]["orgs"]|b[3]["orgs"]
    used=a[3]["used"]|b[3]["used"]|a[4]|b[4]
    wi,wk,wo=rotation._roster(witnesses)
    if (not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin
            or (wi|set(witnesses["revoked"])).intersection(ids)
            or wk.intersection(keys) or wo.intersection(orgs)
            or not remote._hex(nonce) or nonce in used):
        raise ValueError("federation witness independence or challenge mismatch")
    views=sorted([a[0],b[0]],key=registry._canonical)
    claim={"schema_version":"9.3.0","handoff_sha256":p["handoff_sha256"],
           "policy_sha256":hashlib.sha256(registry._canonical(p)).hexdigest(),
           "views":views,**comparison,"federation_roster_sha256":witness_pin,
           "challenge_sha256":nonce,"authorization_granted":False,"quarantine_required":True}
    if include_context:
        return claim,keys,orgs,{"ids":ids,"keys":keys,"orgs":orgs,"used":used,
                               "rotation":[{i:v[0] for i,v in x[1].items()} for x in (a,b)],
                               "review":[x[2] for x in (a,b)]}
    return claim,keys,orgs


def prepare_federation_checkpoint(path,left,right,witnesses,witness_pin,nonce):
    try:
        left,right,witnesses=copy.deepcopy((left,right,witnesses))
        claim,_,_=_proposal(path,left,right,witnesses,witness_pin,nonce)
        return _deny("federation comparison reviewed hold",federation_checkpoint_prepared=True,
                     **_flags(claim),claim=claim)
    except ERRORS:
        return _deny("federation comparison denied")


def _flags(claim):
    return {k:claim[k] for k in ("rotation_fork_detected","review_divergence_detected",
        "federation_conflict_frozen","retired_ids","retired_keys","retired_organizations")}


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"authority_federation_checkpoint":TABLE}
    expected.update({"federation_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("federation checkpoint schema mismatch")


def record_federation_checkpoint(path,left,right,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        left,right,witnesses,signatures=copy.deepcopy((left,right,witnesses,signatures))
        claim,keys,orgs=_proposal(path,left,right,witnesses,witness_pin,nonce)
        evidence._quorum(witnesses,signatures,CLAIM_DOMAIN,registry._canonical(claim),keys,orgs)
        raw=registry._canonical({"claim":claim,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("federation checkpoint capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("checkpoint already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO authority_federation_checkpoint VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("federation checkpoint sealed hold",federation_checkpoint_valid=True,
                     federation_checkpoint_recorded=True,checkpoint_sha256=digest,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,**_flags(claim))
    except ERRORS:
        return _deny("federation checkpoint unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_federation_checkpoint(path,expected_checkpoint_pin,left,right,witnesses,witness_pin,nonce):
    conn=None
    try:
        left,right,witnesses=copy.deepcopy((left,right,witnesses))
        claim,keys,orgs=_proposal(path,left,right,witnesses,witness_pin,nonce)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                          "FROM authority_federation_checkpoint LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid federation row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_checkpoint_pin) or digest!=expected_checkpoint_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent federation anchor mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(claim)):
            raise ValueError("federation claim mismatch")
        evidence._quorum(witnesses,e["signatures"],CLAIM_DOMAIN,registry._canonical(claim),keys,orgs)
        return _deny("federation checkpoint audited hold",federation_checkpoint_valid=True,
                     checkpoint_sha256=digest,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,**_flags(claim))
    except ERRORS:
        return _deny("federation audit denied")
    finally:
        if conn is not None:
            conn.close()
