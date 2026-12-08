#!/usr/bin/env python3
"""v9.0 independent runtime generation succession, denial-only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("audit_v89",
    Path(__file__).with_name("rfc3161_runtime_evidence_continuity.py"))
audit=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(audit)
runtime,remote,registry,evidence=audit.runtime,audit.remote,audit.registry,audit.evidence
gate=runtime.gate
ERRORS=audit.ERRORS
DOMAIN=b"PALACO-RUNTIME-GENERATION-HANDOFF-V9.0\x00"
ROSTER_DOMAIN=b"PALACO-RUNTIME-SUCCESSION-WITNESSES-V9.0\x00"
CLAIM_DOMAIN=b"PALACO-RUNTIME-GENERATION-CLAIM-V9.0\x00"
MAX_BYTES=65536
FIELDS={"path","head","count","inputs","successor_id","witnesses","witness_pin","auditors","auditor_pin"}
TABLE="CREATE TABLE runtime_generation_handoff(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER generation_handoff_no_"+op.lower()+" BEFORE "+op+
        " ON runtime_generation_handoff BEGIN SELECT RAISE(ABORT, 'sealed runtime handoff'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**audit._deny(reason),"runtime_generation_handoff_valid":False,
            "runtime_generation_handoff_prepared":False,"runtime_generation_handoff_recorded":False,
            "generation_writer_activated":False,"global_generation_uniqueness_proven":False,**fields}


def _policy(generation):
    a=generation["inputs"]
    s=a["source"]
    return {"successor_id":generation["successor_id"],
            "witnesses":generation["witnesses"],"witness_pin":generation["witness_pin"],
            "auditors":generation["auditors"],"auditor_pin":generation["auditor_pin"],
            "gate_policy":{k:a[k] for k in ("witnesses","witness_pin","reviewers","reviewer_pin")},
            "source_policy":{k:v for k,v in s.items() if k not in ("path","head","count")}}


def _capture(g):
    if (type(g) is not dict or set(g)!=FIELDS or type(g["count"]) is not int
            or not 1<=g["count"]<=audit.MAX_EVENTS or not remote._hex(g["head"])):
        raise ValueError("invalid pinned audit generation")
    a=g["inputs"]
    runtime._separate(g["path"],a)
    conn=audit._open(g["path"],False)
    try:
        row=conn.execute("SELECT CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END "
                         "FROM runtime_evidence_continuity WHERE seq=1").fetchone()
        if row is None or type(row[0]) is not bytes:
            raise ValueError("missing first audit")
        event=json.loads(row[0])
        base,state=audit._context(a,g["successor_id"],event["runtime"]["claim"]["challenge_sha256"],
                                  g["witnesses"],g["witness_pin"],g["auditors"],g["auditor_pin"])
        used,pins=audit._scan(conn,g["head"],g["count"],base,state,g["witnesses"],
                              g["auditors"],g["auditor_pin"])
    finally:
        conn.close()
    # Independently reverify the exact gate and revocation anchors for prefix proof.
    history,gs,source_used,current=gate._capture(a["revocation_path"],a["revocation_head"],
        a["revocation_count"],a["source"],a["witnesses"],a["witness_pin"])
    conn=gate._open(a["path"],False)
    try:
        last,_=gate._scan(conn,a["head"],a["count"],history,gs,source_used,a["reviewers"],a["reviewer_pin"])
        if not current or last!=a["revocation_count"]:
            raise ValueError("stale gate generation")
        heads=dict(conn.execute("SELECT seq,digest FROM successor_admission_reviews ORDER BY seq"))
    finally:
        conn.close()
    state["ids"].update(g["auditors"]["keys"])
    state["keys"].update(g["auditors"]["keys"].values())
    state["orgs"].update(g["auditors"]["organizations"].values())
    blocked=set(history[a["revocation_count"]][1]["blocked_successor_ids"])
    summary={"audit_head_sha256":g["head"],"audit_event_count":g["count"],
             "review_head_sha256":a["head"],"review_event_count":a["count"],
             "revocation_head_sha256":a["revocation_head"],"revocation_event_count":a["revocation_count"],
             "continuity_head_sha256":base["continuity_head_sha256"],
             "continuity_event_count":base["continuity_event_count"],
             "runtime_roster_sha256":g["witness_pin"],"auditor_roster_sha256":g["auditor_pin"],
             "activation_schema_sha256":base["activation_schema_sha256"],
             "verdict":base["verdict"],"blocked_successor_ids":sorted(blocked),
             "audit_challenges_sha256":hashlib.sha256(registry._canonical(sorted(used))).hexdigest()}
    return summary,state,used,pins,heads,history,blocked


def _separate(path,old,new):
    a,b=old["inputs"],new["inputs"]
    for g in (old,new):
        runtime._separate(path,g["inputs"])
        evidence._separate(path,g["path"])
    for x in (old["path"],a["path"]):
        for y in (new["path"],b["path"]):
            evidence._separate(x,y)
    # Each audit/gate must also be separate from the other generation's sources.
    for x in (old["path"],a["path"]):
        gate._separate(x,b["revocation_path"],b["source"])
    for x in (new["path"],b["path"]):
        gate._separate(x,a["revocation_path"],a["source"])


def _proposal(path,old,new,witnesses,witness_pin,nonce,*,include_context=False):
    _separate(path,old,new)
    if registry._canonical(_policy(old))!=registry._canonical(_policy(new)):
        raise ValueError("fixed trust policy mismatch")
    a,ast,au,ap,ah,ar,ab=_capture(old)
    b,bst,bu,bp,bh,br,bb=_capture(new)
    if (b["review_event_count"]<=a["review_event_count"]
            or bh.get(a["review_event_count"])!=a["review_head_sha256"]
            or b["revocation_event_count"]<a["revocation_event_count"]
            or br[a["revocation_event_count"]][0]!=a["revocation_head_sha256"]
            or b["continuity_event_count"]<a["continuity_event_count"]
            or not ab.issubset(bb)
            or not ast["runtime_prior_nonces"].issubset(bst["runtime_prior_nonces"])
            or au.intersection(bu|bst["runtime_prior_nonces"])
            or bu.intersection(ast["runtime_prior_nonces"])
            or ap.intersection(bp)):
        raise ValueError("generation rollback, fork or challenge replay")
    # Revocation prefix replay against the new continuity source proves continuity
    # of the old source prefix as well: both terminal revocation claims are current.
    ids=ast["ids"]|bst["ids"]
    keys=ast["keys"]|bst["keys"]
    orgs=ast["orgs"]|bst["orgs"]
    used=au|bu|ast["runtime_prior_nonces"]|bst["runtime_prior_nonces"]
    if (not remote._hex(nonce) or nonce in used
            or not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin
            or set(witnesses["keys"]).intersection(ids)
            or set(witnesses["keys"].values()).intersection(keys)
            or set(witnesses["organizations"].values()).intersection(orgs)):
        raise ValueError("independent succession witness or challenge required")
    claim={"schema_version":"9.0.0","successor_id":old["successor_id"],
           "fixed_policy_sha256":hashlib.sha256(registry._canonical(_policy(old))).hexdigest(),
           "predecessor":a,"successor":b,"handoff_roster_sha256":witness_pin,
           "challenge_sha256":nonce,"authorization_granted":False,
           "execution_dispatched":False,"quarantine_required":True}
    if include_context:
        return claim,keys,orgs,{"ids":ids,"used":used}
    return claim,keys,orgs


def prepare_runtime_generation_handoff(path,old,new,witnesses,witness_pin,nonce):
    try:
        old,new,witnesses=copy.deepcopy((old,new,witnesses))
        claim,_,_=_proposal(path,old,new,witnesses,witness_pin,nonce)
        return _deny("runtime succession prepared hold",runtime_generation_handoff_prepared=True,claim=claim)
    except ERRORS:
        return _deny("runtime succession preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"runtime_generation_handoff":TABLE}
    expected.update({"generation_handoff_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("handoff schema mismatch")


def record_runtime_generation_handoff(path,old,new,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        old,new,witnesses,signatures=copy.deepcopy((old,new,witnesses,signatures))
        claim,keys,orgs=_proposal(path,old,new,witnesses,witness_pin,nonce)
        evidence._quorum(witnesses,signatures,CLAIM_DOMAIN,registry._canonical(claim),keys,orgs)
        raw=registry._canonical({"claim":claim,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("handoff capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            raise ValueError("handoff already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO runtime_generation_handoff VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("runtime generation handoff recorded hold",runtime_generation_handoff_valid=True,
                     runtime_generation_handoff_recorded=True,managed_activation_fenced=True,
                     handoff_sha256=digest,handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("runtime generation handoff unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_runtime_generation_handoff(path,expected_handoff_pin,old,new,witnesses,witness_pin,nonce):
    conn=None
    try:
        old,new,witnesses=copy.deepcopy((old,new,witnesses))
        claim,keys,orgs=_proposal(path,old,new,witnesses,witness_pin,nonce)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                          "FROM runtime_generation_handoff LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid handoff row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_handoff_pin) or digest!=expected_handoff_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent handoff pin mismatch")
        event=json.loads(raw)
        if (registry._canonical(event)!=raw or type(event) is not dict
                or set(event)!={"claim","signatures"}
                or registry._canonical(event["claim"])!=registry._canonical(claim)):
            raise ValueError("handoff binding mismatch")
        evidence._quorum(witnesses,event["signatures"],CLAIM_DOMAIN,registry._canonical(claim),keys,orgs)
        return _deny("runtime generation handoff audited hold",runtime_generation_handoff_valid=True,
                     managed_activation_fenced=True,handoff_sha256=digest,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("runtime generation handoff audit denied")
    finally:
        if conn is not None:
            conn.close()
