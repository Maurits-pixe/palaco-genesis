#!/usr/bin/env python3
"""v7.5 local dual-register freeze and independent conflict custody claims."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("cross_handoff_v74",
    Path(__file__).with_name("rfc3161_cross_register_handoff_conflicts.py"))
conflict=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conflict)
handoff,remote,registry,evidence=conflict.handoff,conflict.remote,conflict.registry,conflict.evidence
ERRORS=conflict.ERRORS
DOMAIN=b"PALACO-HANDOFF-CONFLICT-CUSTODY-V7.5\x00"
ROSTER_DOMAIN=b"PALACO-HANDOFF-CUSTODIANS-V7.5\x00"
SEAL_DOMAIN=b"PALACO-DUAL-QUARANTINE-SEAL-V7.5\x00"
MAX_SEAL=6*1024*1024
TABLE="CREATE TABLE quarantine_custody(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
TRIGGERS={
    "quarantine_handoff_insert":("INSERT","publication_handoffs"),
    "quarantine_handoff_update":("UPDATE","publication_handoffs"),
    "quarantine_handoff_delete":("DELETE","publication_handoffs"),
    "quarantine_custody_insert":("INSERT","quarantine_custody"),
    "quarantine_custody_update":("UPDATE","quarantine_custody"),
    "quarantine_custody_delete":("DELETE","quarantine_custody")}


def _deny(reason,**fields):
    return {**conflict._deny(reason),"dual_register_quarantine_valid":False,
            "dual_register_write_fences_installed":False,"conflict_custody_claims_valid":False,
            "external_conflict_custody_proven":False,**fields}


def _sql(name,schema=""):
    op,table=TRIGGERS[name]
    return ("CREATE TRIGGER "+schema+name+" BEFORE "+op+" ON "+table+
            " BEGIN SELECT RAISE(ABORT, 'constitutional quarantine'); END")


def _claim(event,pin,roster_pin,nonce):
    return {"schema_version":"7.5.0","conflict_sha256":pin,
            "conflict_envelope_sha256":hashlib.sha256(registry._canonical(event)).hexdigest(),
            "origin":event["claim"]["origin"],"view_sha256":event["claim"]["view_sha256"],
            "custodian_roster_sha256":roster_pin,"challenge_sha256":nonce,
            "quarantine_required":True}


def _read_conflict(path,pin):
    conn=conflict._open(path,False)
    try:
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=5242880 THEN raw ELSE NULL END,digest "
                          "FROM handoff_conflict LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid conflict record")
        _,raw,digest=rows[0]
        if (not remote._hex(pin) or pin!=digest or hashlib.sha256(
                conflict.DOMAIN+bytes.fromhex(conflict.GENESIS)+raw).hexdigest()!=pin):
            raise ValueError("conflict pin mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical conflict record")
        return event
    finally:
        conn.close()


def _verify(seal,origin,ar,ap,reviewers,rp,custodians,cp,expected_conflict_pin):
    if (type(seal) is not dict or set(seal)!={"conflict","claim","signatures"}
            or not remote._hex(cp) or remote._digest(ROSTER_DOMAIN,custodians)!=cp):
        raise ValueError("invalid custody envelope")
    event=seal["conflict"]
    raw=registry._canonical(event)
    if (not 1<=len(raw)<=conflict.MAX_BYTES or not remote._hex(expected_conflict_pin)
            or hashlib.sha256(conflict.DOMAIN+bytes.fromhex(conflict.GENESIS)+raw).hexdigest()
               !=expected_conflict_pin):
        raise ValueError("conflict bytes mismatch")
    divergence=conflict._verify(event,origin,ar,ap,reviewers,rp)
    _,a,b=conflict._compare(event["views"],origin,ar,ap)
    nonce=seal["claim"]["challenge_sha256"]
    if (not remote._hex(nonce) or nonce in a[2]|b[2]|{event["claim"]["challenge_sha256"]}
            or seal["claim"]!=_claim(event,expected_conflict_pin,cp,nonce)):
        raise ValueError("custody challenge or binding mismatch")
    state=origin[2]
    members=list(a[1]["members"].items())+list(b[1]["members"].items())
    ids=state["ids"]|{sid for sid,_ in members}|set(ar["keys"])|set(reviewers["keys"])
    keys=state["keys"]|{m["key"] for _,m in members}|set(ar["keys"].values())|set(reviewers["keys"].values())
    orgs=state["orgs"]|{m["organization"] for _,m in members}|set(ar["organizations"].values())|set(reviewers["organizations"].values())
    if set(custodians["keys"]).intersection(ids):
        raise ValueError("custodian identity overlap")
    evidence._quorum(custodians,seal["signatures"],DOMAIN,
                     registry._canonical(seal["claim"]),keys,orgs)
    return divergence


def _connect(left,right,write):
    evidence._separate(left,right)
    paths=[Path(p) for p in (left,right)]
    if any(not p.is_absolute() or p.resolve()!=p or not p.is_file() for p in paths):
        raise ValueError("trusted existing canonical paths required")
    mode="rw" if write else "ro"
    conn=sqlite3.connect(paths[0].as_uri()+"?mode="+mode,uri=True,isolation_level=None,timeout=5)
    try:
        conn.execute("ATTACH DATABASE ? AS rival",(paths[1].as_uri()+"?mode="+mode,))
        if write:
            for schema in ("main","rival"):
                if conn.execute("PRAGMA "+schema+".journal_mode").fetchone()[0]!="delete":
                    raise ValueError("rollback journal DELETE required")
                conn.execute("PRAGMA "+schema+".synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        return conn
    except BaseException:
        conn.close()
        raise


def _view(conn,schema,view):
    rows=[]
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
            "FROM "+schema+".publication_handoffs ORDER BY seq"):
        if type(raw) is not bytes or len(rows)>=handoff.MAX_EVENTS:
            raise ValueError("invalid live view")
        rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
    if rows!=view["rows"]:
        raise ValueError("live view changed")


def _match(conn,event):
    # Match the two exact verified snapshots independent of caller path order.
    left=conn.execute("SELECT digest FROM main.publication_handoffs ORDER BY seq DESC LIMIT 1").fetchone()
    views=event["views"]
    matches=[i for i,v in enumerate(views) if left==(v["head"],)]
    if len(matches)!=1:
        raise ValueError("live register is not either pinned view")
    _view(conn,"main",views[matches[0]])
    _view(conn,"rival",views[1-matches[0]])


def _install(conn,schema,raw,digest):
    conn.execute(TABLE.replace("CREATE TABLE ","CREATE TABLE "+schema+".",1))
    conn.execute("INSERT INTO "+schema+".quarantine_custody VALUES (1,?,?)",(raw,digest))
    for name in TRIGGERS:
        conn.execute(_sql(name,schema+"."))


def _read_seal(conn,schema):
    table=conn.execute("SELECT sql FROM "+schema+".sqlite_master WHERE type='table' AND name='quarantine_custody'").fetchone()
    if table!=(TABLE,):
        raise ValueError("missing or modified custody table")
    for name in TRIGGERS:
        row=conn.execute("SELECT sql FROM "+schema+".sqlite_master WHERE type='trigger' AND name=?",(name,)).fetchone()
        if row!=(_sql(name),):
            raise ValueError("missing or modified write fence")
    rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=6291456 THEN raw ELSE NULL END,digest FROM "+
                      schema+".quarantine_custody LIMIT 2").fetchall()
    if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
        raise ValueError("invalid custody seal")
    return rows[0][1:]


def enforce_dual_register_quarantine(left,right,conflict_path,expected_conflict_pin,
        publication_inputs,anchor_roster,anchor_pin,reviewers,review_pin,
        custodians,custodian_pin,nonce,signatures):
    conn=None
    try:
        a,ar,rv,cu,sigs=copy.deepcopy((publication_inputs,anchor_roster,reviewers,custodians,signatures))
        for p in (left,right,conflict_path):
            handoff._separate(p,a)
        for p in (left,right):
            evidence._separate(p,conflict_path)
        origin=handoff._origin(a)
        event=_read_conflict(conflict_path,expected_conflict_pin)
        seal={"conflict":event,"claim":_claim(event,expected_conflict_pin,custodian_pin,nonce),
              "signatures":sigs}
        divergence=_verify(seal,origin,ar,anchor_pin,rv,review_pin,cu,custodian_pin,expected_conflict_pin)
        raw=registry._canonical(seal)
        if not 1<=len(raw)<=MAX_SEAL:
            raise ValueError("custody seal capacity")
        digest=hashlib.sha256(SEAL_DOMAIN+raw).hexdigest()
        conn=_connect(left,right,True)
        _match(conn,event)
        for schema in ("main","rival"):
            _install(conn,schema,raw,digest)
            if _read_seal(conn,schema)!=(raw,digest):
                raise ValueError("installed seal mismatch")
        conn.execute("COMMIT")
        return _deny("dual register quarantine installed hold",dual_register_quarantine_valid=True,
                     dual_register_write_fences_installed=True,conflict_custody_claims_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     custody_seal_sha256=digest,divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("dual register quarantine not confirmed; audit both registers")
    finally:
        if conn is not None:
            conn.close()


def audit_dual_register_quarantine(left,right,expected_seal_pin,expected_conflict_pin,
        publication_inputs,anchor_roster,anchor_pin,reviewers,review_pin,custodians,custodian_pin):
    conn=None
    try:
        a,ar,rv,cu=copy.deepcopy((publication_inputs,anchor_roster,reviewers,custodians))
        for p in (left,right):
            handoff._separate(p,a)
        origin=handoff._origin(a)
        conn=_connect(left,right,False)
        raw,digest=_read_seal(conn,"main")
        if (_read_seal(conn,"rival")!=(raw,digest) or not remote._hex(expected_seal_pin)
                or digest!=expected_seal_pin or hashlib.sha256(SEAL_DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent dual seal mismatch")
        seal=json.loads(raw.decode("utf-8"))
        if registry._canonical(seal)!=raw:
            raise ValueError("noncanonical seal")
        divergence=_verify(seal,origin,ar,anchor_pin,rv,review_pin,cu,custodian_pin,expected_conflict_pin)
        _match(conn,seal["conflict"])
        return _deny("dual register quarantine audited hold",dual_register_quarantine_valid=True,
                     dual_register_write_fences_installed=True,conflict_custody_claims_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     custody_seal_sha256=digest,divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("dual register quarantine audit denied")
    finally:
        if conn is not None:
            conn.close()
