#!/usr/bin/env python3
"""v7.4 independently witnessed cross-register handoff conflicts; HOLD only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("handoff_v73",
    Path(__file__).with_name("rfc3161_recovery_publication_witness_succession.py"))
handoff=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(handoff)
remote,registry,evidence=handoff.remote,handoff.registry,handoff.evidence
ERRORS=handoff.base.retrieval.ERRORS
DOMAIN=b"PALACO-HANDOFF-CONFLICT-LEDGER-V7.4\x00"
VIEW_DOMAIN=b"PALACO-HANDOFF-CONFLICT-VIEW-V7.4\x00"
REVIEW_DOMAIN=b"PALACO-HANDOFF-CONFLICT-REVIEW-V7.4\x00"
ROSTER_DOMAIN=b"PALACO-HANDOFF-CONFLICT-REVIEWERS-V7.4\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_BYTES=5*1024*1024
SCHEMA="""CREATE TABLE IF NOT EXISTS handoff_conflict(
    seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS handoff_conflict_no_update BEFORE UPDATE ON handoff_conflict
    BEGIN SELECT RAISE(ABORT, 'immutable handoff conflict'); END;
    CREATE TRIGGER IF NOT EXISTS handoff_conflict_no_delete BEFORE DELETE ON handoff_conflict
    BEGIN SELECT RAISE(ABORT, 'immutable handoff conflict'); END;"""


def _deny(reason,**fields):
    return {**handoff._deny(reason),"cross_register_comparison_valid":False,
            "handoff_split_view_detected":False,"handoff_conflict_recorded":False,
            "handoff_conflict_ledger_valid":False,"independent_conflict_review_valid":False,
            "handoff_quarantine_active":False,**fields}


def _capture(view,origin,ar,pin):
    if (type(view) is not dict or set(view)!={"path","head","count","roster_pin"}
            or type(view["count"]) is not int or not 1<=view["count"]<=handoff.MAX_EVENTS):
        raise ValueError("invalid view")
    conn=handoff._open(view["path"],False)
    try:
        roster,_=handoff._scan(conn,view["head"],view["count"],origin,ar,pin)
        if handoff._pin(roster)!=view["roster_pin"]:
            raise ValueError("terminal roster mismatch")
        rows=[]
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
                "FROM publication_handoffs ORDER BY seq"):
            if type(raw) is not bytes or len(rows)>=handoff.MAX_EVENTS:
                raise ValueError("invalid handoff row")
            rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
        return {"head":view["head"],"count":view["count"],"roster_pin":view["roster_pin"],"rows":rows}
    finally:
        conn.close()


def _replay(view,origin,ar,pin):
    if (type(view) is not dict or set(view)!={"head","count","roster_pin","rows"}
            or not remote._hex(view["head"]) or not remote._hex(view["roster_pin"])
            or type(view["count"]) is not int or not 1<=view["count"]<=handoff.MAX_EVENTS
            or type(view["rows"]) is not list or len(view["rows"])!=view["count"]
            or not remote._hex(pin) or remote._digest(handoff.ANCHOR_ROSTER_DOMAIN,ar)!=pin):
        raise ValueError("invalid pinned view")
    context,old,state,used=origin
    used=set(used)
    previous=handoff.GENESIS
    heads=[previous]
    for seq,row in enumerate(view["rows"],1):
        if (type(row) is not dict or set(row)!={"seq","previous","raw","digest"}
                or type(row["seq"]) is not int or row["seq"]!=seq or row["previous"]!=previous
                or type(row["raw"]) is not str or len(row["raw"])>2*handoff.MAX_BYTES):
            raise ValueError("invalid row")
        raw=bytes.fromhex(row["raw"])
        if (raw.hex()!=row["raw"] or not 1<=len(raw)<=handoff.MAX_BYTES
                or handoff._hash(previous,seq,raw)!=row["digest"]):
            raise ValueError("view chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical handoff")
        old=handoff._check(event,context,old,state,used,previous,seq-1,ar,pin)
        previous=row["digest"]
        heads.append(previous)
    if previous!=view["head"] or handoff._pin(old)!=view["roster_pin"]:
        raise ValueError("view terminal mismatch")
    return heads,old,used


def _compare(views,origin,ar,pin):
    if type(views) is not list or len(views)!=2:
        raise ValueError("two views required")
    a,b=(_replay(v,origin,ar,pin) for v in views)
    divergence=next((i for i in range(1,min(len(a[0]),len(b[0]))) if a[0][i]!=b[0][i]),None)
    return divergence,a,b


def _views(left,right,origin,ar,pin):
    evidence._separate(left["path"],right["path"])
    return sorted([_capture(left,origin,ar,pin),_capture(right,origin,ar,pin)],
                  key=lambda v:remote._digest(VIEW_DOMAIN,v))


def _claim(origin,views,divergence,anchor_pin,review_pin,nonce):
    return {"schema_version":"7.4.0","origin":origin[0],"anchor_roster_sha256":anchor_pin,
            "review_roster_sha256":review_pin,"view_sha256":[remote._digest(VIEW_DOMAIN,v) for v in views],
            "divergence_handoff_index":divergence,"challenge_sha256":nonce,
            "handoff_quarantine_active":True}


def prepare_handoff_conflict(left,right,publication_inputs,anchor_roster,anchor_pin):
    """Read both snapshots, validate all signatures; no durable quarantine yet."""
    try:
        left,right,a,ar=copy.deepcopy((left,right,publication_inputs,anchor_roster))
        for v in (left,right):
            handoff._separate(v["path"],a)
        origin=handoff._origin(a)
        views=_views(left,right,origin,ar,anchor_pin)
        divergence,_,_=_compare(views,origin,ar,anchor_pin)
        return _deny("cross-register histories compared hold",cross_register_comparison_valid=True,
                     handoff_split_view_detected=divergence is not None,divergence_handoff_index=divergence,
                     temporal_quarantine_active=origin[0]["temporal_quarantine_active"] or divergence is not None,
                     conflict_views=views,origin=origin[0])
    except ERRORS:
        return _deny("cross-register comparison denied")


def _verify(event,origin,ar,pin,reviewers,review_pin):
    if (type(event) is not dict or set(event)!={"views","claim","signatures"}
            or not remote._hex(review_pin) or remote._digest(ROSTER_DOMAIN,reviewers)!=review_pin):
        raise ValueError("invalid review envelope")
    views=event["views"]
    if type(views) is not list or len(views)!=2 or views!=sorted(
            views,key=lambda v:remote._digest(VIEW_DOMAIN,v)):
        raise ValueError("noncanonical view order")
    divergence,a,b=_compare(views,origin,ar,pin)
    if divergence is None:
        raise ValueError("identical or prefix history is not conflict")
    nonce=event["claim"]["challenge_sha256"]
    if (not remote._hex(nonce) or nonce in a[2]|b[2]
            or event["claim"]!=_claim(origin,views,divergence,pin,review_pin,nonce)):
        raise ValueError("conflict review binding or nonce mismatch")
    state=origin[2]
    members=list(a[1]["members"].items())+list(b[1]["members"].items())
    ids=state["ids"]|{sid for sid,_ in members}|set(ar["keys"])
    keys=state["keys"]|{m["key"] for _,m in members}|set(ar["keys"].values())
    orgs=state["orgs"]|{m["organization"] for _,m in members}|set(ar["organizations"].values())
    if set(reviewers["keys"]).intersection(ids):
        raise ValueError("reviewer identity overlap")
    evidence._quorum(reviewers,event["signatures"],REVIEW_DOMAIN,
                     registry._canonical(event["claim"]),keys,orgs)
    return divergence


def _open(path,write):
    if write:
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            return conn
        except BaseException:
            conn.close()
            raise
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,
                         isolation_level=None,timeout=5)
    conn.execute("BEGIN")
    return conn


def record_handoff_conflict(path,left,right,publication_inputs,anchor_roster,anchor_pin,
                            reviewers,review_pin,nonce,signatures):
    """Write exactly one independently reviewed conflict; never modify either source."""
    conn=None
    try:
        left,right,a,ar,reviewers,signatures=copy.deepcopy(
            (left,right,publication_inputs,anchor_roster,reviewers,signatures))
        handoff._separate(path,a)
        for v in (left,right):
            handoff._separate(v["path"],a)
            evidence._separate(path,v["path"])
        origin=handoff._origin(a)
        views=_views(left,right,origin,ar,anchor_pin)
        divergence,_,_=_compare(views,origin,ar,anchor_pin)
        event={"views":views,"claim":_claim(origin,views,divergence,anchor_pin,review_pin,nonce),
               "signatures":signatures}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("conflict capacity")
        divergence=_verify(event,origin,ar,anchor_pin,reviewers,review_pin)
        conn=_open(path,True)
        if conn.execute("SELECT COUNT(*) FROM handoff_conflict").fetchone()[0]!=0:
            raise ValueError("conflict already sealed")
        digest=hashlib.sha256(DOMAIN+bytes.fromhex(GENESIS)+raw).hexdigest()
        conn.execute("INSERT INTO handoff_conflict VALUES (1,?,?)",(raw,digest))
        conn.execute("COMMIT")
        return _deny("independent conflict recorded hold",cross_register_comparison_valid=True,
                     handoff_split_view_detected=True,handoff_conflict_recorded=True,
                     handoff_conflict_ledger_valid=True,independent_conflict_review_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     conflict_sha256=digest,divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("handoff conflict recording denied")
    finally:
        if conn is not None:
            conn.close()


def audit_handoff_conflict(path,expected_conflict_pin,publication_inputs,anchor_roster,anchor_pin,
                          reviewers,review_pin):
    """Reverify stored views without either handoff database; upstream origin still required."""
    conn=None
    try:
        a,ar,reviewers=copy.deepcopy((publication_inputs,anchor_roster,reviewers))
        handoff._separate(path,a)
        origin=handoff._origin(a)
        conn=_open(path,False)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=5242880 THEN raw ELSE NULL END,digest "
                          "FROM handoff_conflict LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid conflict ledger")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_conflict_pin) or digest!=expected_conflict_pin
                or hashlib.sha256(DOMAIN+bytes.fromhex(GENESIS)+raw).hexdigest()!=digest):
            raise ValueError("independent conflict anchor mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical conflict")
        divergence=_verify(event,origin,ar,anchor_pin,reviewers,review_pin)
        return _deny("historical conflict audited hold",cross_register_comparison_valid=True,
                     handoff_split_view_detected=True,handoff_conflict_ledger_valid=True,
                     independent_conflict_review_valid=True,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,conflict_sha256=digest,
                     divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("handoff conflict audit denied")
    finally:
        if conn is not None:
            conn.close()
