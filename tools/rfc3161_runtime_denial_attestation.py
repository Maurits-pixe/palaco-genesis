#!/usr/bin/env python3
"""v8.8 controlled local activation denial probe and independent attestation."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("gate_v87",
    Path(__file__).with_name("rfc3161_successor_revocation_gate.py"))
gate=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)
remote,registry,evidence=gate.remote,gate.registry,gate.evidence
ERRORS=gate.ERRORS
DOMAIN=b"PALACO-RUNTIME-DENIAL-ATTESTATION-V8.8\x00"
ROSTER_DOMAIN=b"PALACO-RUNTIME-DENIAL-WITNESSES-V8.8\x00"
CLAIM_DOMAIN=b"PALACO-RUNTIME-DENIAL-CLAIM-V8.8\x00"
MAX_BYTES=32768
FIELDS={"path","head","count","revocation_path","revocation_head","revocation_count",
        "source","witnesses","witness_pin","reviewers","reviewer_pin"}
TABLE="CREATE TABLE runtime_denial_attestation(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER runtime_denial_no_"+op.lower()+" BEFORE "+op+
        " ON runtime_denial_attestation BEGIN SELECT RAISE(ABORT, 'sealed runtime denial'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**gate._deny(reason),"runtime_denial_probe_valid":False,
            "runtime_denial_attestation_valid":False,"runtime_denial_recorded":False,
            "runtime_claim_prepared":False,"execution_dispatched":False,
            "external_runtime_enforcement_proven":False,**fields}


def _separate(path,inputs):
    if type(inputs) is not dict or set(inputs)!=FIELDS:
        raise ValueError("invalid pinned gate inputs")
    gate._separate(inputs["path"],inputs["revocation_path"],inputs["source"])
    gate._separate(path,inputs["revocation_path"],inputs["source"])
    evidence._separate(path,inputs["path"])


def _probe(conn,sid):
    """Fixed DML only; never commit or dispatch an external operation."""
    try:
        conn.execute("INSERT INTO successor_activation(successor_id) VALUES (?)",(sid,))
    except sqlite3.IntegrityError as exc:
        if (getattr(exc,"sqlite_errorcode",None)!=sqlite3.SQLITE_CONSTRAINT_TRIGGER
                or str(exc)!="GO-13 activation denied"):
            raise ValueError("unexpected activation rejection") from exc
    else:
        raise ValueError("activation fence unexpectedly accepted write")
    gate._schema(conn)


def _subject(inputs,sid,nonce,witnesses,pin,probe):
    if (type(inputs) is not dict or set(inputs)!=FIELDS or not remote._hex(sid)
            or not remote._hex(nonce) or not remote._hex(pin)
            or remote._digest(ROSTER_DOMAIN,witnesses)!=pin
            or type(inputs["count"]) is not int or not 1<=inputs["count"]<=gate.MAX_EVENTS):
        raise ValueError("invalid runtime request")
    a=inputs
    gate._separate(a["path"],a["revocation_path"],a["source"])
    history,state,source_used,current=gate._capture(a["revocation_path"],a["revocation_head"],
        a["revocation_count"],a["source"],a["witnesses"],a["witness_pin"])
    if not current:
        raise ValueError("stale revocation evidence")
    conn=sqlite3.connect(Path(a["path"]).resolve().as_uri()+("?mode=rw" if probe else "?mode=ro"),
                         uri=True,isolation_level=None,timeout=5)
    try:
        conn.execute("BEGIN IMMEDIATE" if probe else "BEGIN")
        gate._schema(conn)
        last,used=gate._scan(conn,a["head"],a["count"],history,state,source_used,
                             a["reviewers"],a["reviewer_pin"])
        if last!=a["revocation_count"]:
            raise ValueError("review not current")
        row=conn.execute("SELECT CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest "
                         "FROM successor_admission_reviews WHERE seq=?",(a["count"],)).fetchone()
        if row is None or type(row[0]) is not bytes or row[1]!=a["head"]:
            raise ValueError("missing terminal review")
        review=json.loads(row[0])["claim"]
        if review["successor_id"]!=sid or review["verdict"] not in ("DENY_REVOKED","DENY_QUARANTINE"):
            raise ValueError("runtime subject does not match latest denial")
        state["ids"].update(a["reviewers"]["keys"])
        state["keys"].update(a["reviewers"]["keys"].values())
        state["orgs"].update(a["reviewers"]["organizations"].values())
        if (nonce in used|source_used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]
                or set(witnesses["keys"]).intersection(state["ids"])
                or set(witnesses["keys"].values()).intersection(state["keys"])
                or set(witnesses["organizations"].values()).intersection(state["orgs"])):
            raise ValueError("runtime witness role or challenge collision")
        state["runtime_prior_nonces"]=used|source_used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]
        if probe:
            _probe(conn,sid)
        claim={"schema_version":"8.8.0","sender_head_sha256":review["sender_head_sha256"],
               "closure_sha256":review["closure_sha256"],"review_head_sha256":a["head"],
               "review_event_count":a["count"],"revocation_head_sha256":a["revocation_head"],
               "revocation_event_count":a["revocation_count"],
               "continuity_head_sha256":review["continuity_head_sha256"],
               "continuity_event_count":review["continuity_event_count"],
               "reviewer_roster_sha256":a["reviewer_pin"],"runtime_roster_sha256":pin,
               "activation_schema_sha256":hashlib.sha256(registry._canonical(gate.OBJECTS)).hexdigest(),
               "successor_id":sid,"verdict":review["verdict"],"challenge_sha256":nonce,
               "probe":"SQLITE_ACTIVATION_INSERT","expected_error":"SQLITE_CONSTRAINT_TRIGGER",
               "expected_message":"GO-13 activation denied","authorization_granted":False,
               "execution_dispatched":False,"quarantine_required":True}
        return claim,state
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        finally:
            conn.close()


def _verify(event,claim,state,witnesses):
    if (type(event) is not dict or set(event)!={"claim","signatures"}
            or registry._canonical(event["claim"])!=registry._canonical(claim)):
        raise ValueError("runtime attestation binding mismatch")
    evidence._quorum(witnesses,event["signatures"],CLAIM_DOMAIN,registry._canonical(claim),
                     state["keys"],state["orgs"])


def prepare_runtime_denial(path,inputs,successor_id,nonce,witnesses,witness_pin):
    try:
        inputs,witnesses=copy.deepcopy((inputs,witnesses))
        _separate(path,inputs)
        claim,_=_subject(inputs,successor_id,nonce,witnesses,witness_pin,True)
        return _deny("local runtime denial observed hold",runtime_denial_probe_valid=True,
                     runtime_claim_prepared=True,claim=claim)
    except ERRORS:
        return _deny("runtime probe unconfirmed; activation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"runtime_denial_attestation":TABLE}
    expected.update({"runtime_denial_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("runtime evidence schema mismatch")


def record_runtime_denial(path,inputs,successor_id,nonce,witnesses,witness_pin,signatures):
    conn=None
    try:
        inputs,witnesses,signatures=copy.deepcopy((inputs,witnesses,signatures))
        _separate(path,inputs)
        claim,state=_subject(inputs,successor_id,nonce,witnesses,witness_pin,True)
        event={"claim":claim,"signatures":signatures}
        _verify(event,claim,state,witnesses)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("runtime attestation capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            raise ValueError("runtime attestation already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO runtime_denial_attestation VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("runtime denial evidence sealed hold",runtime_denial_probe_valid=True,
                     runtime_denial_attestation_valid=True,runtime_denial_recorded=True,
                     managed_activation_fenced=True,runtime_attestation_sha256=digest,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("runtime attestation commit unconfirmed; activation denied")
    finally:
        if conn is not None:
            conn.close()


def audit_runtime_denial(path,expected_attestation_pin,inputs,successor_id,nonce,witnesses,witness_pin):
    conn=None
    try:
        inputs,witnesses=copy.deepcopy((inputs,witnesses))
        _separate(path,inputs)
        claim,state=_subject(inputs,successor_id,nonce,witnesses,witness_pin,False)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest "
                          "FROM runtime_denial_attestation LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid runtime evidence row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_attestation_pin) or digest!=expected_attestation_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent runtime evidence pin mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical runtime evidence")
        _verify(event,claim,state,witnesses)
        return _deny("historical runtime denial attestation audited hold",
                     runtime_denial_attestation_valid=True,managed_activation_fenced=True,
                     runtime_attestation_sha256=digest,handoff_quarantine_active=True,
                     temporal_quarantine_active=True)
    except ERRORS:
        return _deny("runtime denial audit denied")
    finally:
        if conn is not None:
            conn.close()
