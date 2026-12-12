#!/usr/bin/env python3
"""v8.9 independent runtime evidence journal for one pinned gate subject."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("runtime_v88",
    Path(__file__).with_name("rfc3161_runtime_denial_attestation.py"))
runtime=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runtime)
remote,registry,evidence=runtime.remote,runtime.registry,runtime.evidence
ERRORS=runtime.ERRORS
DOMAIN=b"PALACO-RUNTIME-EVIDENCE-CONTINUITY-V8.9\x00"
ROSTER_DOMAIN=b"PALACO-INDEPENDENT-EXECUTION-AUDITORS-V8.9\x00"
CLAIM_DOMAIN=b"PALACO-INDEPENDENT-EXECUTION-AUDIT-V8.9\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,65536
TABLE="CREATE TABLE runtime_evidence_continuity(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 16), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER runtime_continuity_no_"+op.lower()+" BEFORE "+op+
        " ON runtime_evidence_continuity BEGIN SELECT RAISE(ABORT, 'immutable runtime evidence'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**runtime._deny(reason),"runtime_continuity_valid":False,
            "execution_audit_prepared":False,"execution_audit_recorded":False,
            "independent_execution_audit_valid":False,
            "external_execution_audit_proven":False,**fields}


def _read(path,pin):
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        runtime._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest "
                          "FROM runtime_denial_attestation LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid runtime source")
        _,raw,digest=rows[0]
        if (not remote._hex(pin) or digest!=pin
                or hashlib.sha256(runtime.DOMAIN+raw).hexdigest()!=pin):
            raise ValueError("independent runtime source pin mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical runtime source")
        return event
    finally:
        conn.close()


def _context(inputs,sid,nonce,witnesses,witness_pin,auditors,auditor_pin):
    claim,state=runtime._subject(inputs,sid,nonce,witnesses,witness_pin,False)
    state["ids"].update(witnesses["keys"])
    state["keys"].update(witnesses["keys"].values())
    state["orgs"].update(witnesses["organizations"].values())
    if (not remote._hex(auditor_pin) or remote._digest(ROSTER_DOMAIN,auditors)!=auditor_pin
            or set(auditors["keys"]).intersection(state["ids"])
            or set(auditors["keys"].values()).intersection(state["keys"])
            or set(auditors["organizations"].values()).intersection(state["orgs"])):
        raise ValueError("independent execution auditor required")
    # These are returned from the exact pinned source replay, not a second read.
    return claim,state


def _runtime_event(event,pin,base,state,witnesses):
    raw=registry._canonical(event)
    if (not 1<=len(raw)<=runtime.MAX_BYTES or not remote._hex(pin)
            or hashlib.sha256(runtime.DOMAIN+raw).hexdigest()!=pin):
        raise ValueError("runtime envelope digest mismatch")
    nonce=event["claim"]["challenge_sha256"]
    if not remote._hex(nonce) or nonce in state["runtime_prior_nonces"]:
        raise ValueError("runtime challenge replay")
    expected={**base,"challenge_sha256":nonce}
    # The runtime roster was already checked against upstream roles in _subject.
    # Do not prohibit the witness's own key during verification of its signature.
    upstream_keys=state["keys"]-set(witnesses["keys"].values())
    upstream_orgs=state["orgs"]-set(witnesses["organizations"].values())
    runtime._verify(event,expected,{**state,"keys":upstream_keys,"orgs":upstream_orgs},witnesses)
    return nonce


def _claim(event,pin,head,count,auditor_pin,nonce):
    c=event["claim"]
    return {"schema_version":"8.9.0","runtime_attestation_sha256":pin,
            "sender_head_sha256":c["sender_head_sha256"],"closure_sha256":c["closure_sha256"],
            "review_head_sha256":c["review_head_sha256"],"review_event_count":c["review_event_count"],
            "revocation_head_sha256":c["revocation_head_sha256"],
            "revocation_event_count":c["revocation_event_count"],
            "continuity_head_sha256":c["continuity_head_sha256"],
            "continuity_event_count":c["continuity_event_count"],
            "runtime_roster_sha256":c["runtime_roster_sha256"],
            "activation_schema_sha256":c["activation_schema_sha256"],
            "successor_id":c["successor_id"],"verdict":c["verdict"],
            "runtime_challenge_sha256":c["challenge_sha256"],
            "previous_audit_sha256":head,"previous_audit_count":count,
            "auditor_roster_sha256":auditor_pin,"challenge_sha256":nonce,
            "authorization_granted":False,"execution_dispatched":False,
            "quarantine_required":True}


def _check(event,base,state,witnesses,auditors,auditor_pin,head,count,used,pins):
    if type(event) is not dict or set(event)!={"runtime","runtime_sha256","claim","signatures"}:
        raise ValueError("invalid execution audit event")
    rt,pin=event["runtime"],event["runtime_sha256"]
    rn=_runtime_event(rt,pin,base,state,witnesses)
    nonce=event["claim"]["challenge_sha256"]
    if (pin in pins or not remote._hex(nonce) or rn==nonce or rn in used or nonce in used
            or nonce in state["runtime_prior_nonces"]
            or registry._canonical(event["claim"])!=registry._canonical(
                _claim(rt,pin,head,count,auditor_pin,nonce))):
        raise ValueError("duplicate or unbound audit")
    evidence._quorum(auditors,event["signatures"],CLAIM_DOMAIN,
                     registry._canonical(event["claim"]),state["keys"],state["orgs"])
    pins.add(pin)
    used.update((rn,nonce))


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"runtime_evidence_continuity":TABLE}
    expected.update({"runtime_continuity_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("runtime continuity schema mismatch")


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


def _scan(conn,head,count,base,state,witnesses,auditors,auditor_pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid external audit anchor")
    previous,actual=GENESIS,0
    used,pins=set(),set()
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END,digest "
            "FROM runtime_evidence_continuity ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("runtime audit chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical runtime audit")
        _check(event,base,state,witnesses,auditors,auditor_pin,previous,actual,used,pins)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent audit terminal mismatch")
    return used,pins


def _candidate(path,source_path,source_pin,inputs,sid,witnesses,witness_pin,auditors,auditor_pin):
    runtime._separate(path,inputs)
    runtime._separate(source_path,inputs)
    evidence._separate(path,source_path)
    event=_read(source_path,source_pin)
    base,state=_context(inputs,sid,event["claim"]["challenge_sha256"],witnesses,witness_pin,auditors,auditor_pin)
    rn=_runtime_event(event,source_pin,base,state,witnesses)
    return event,base,state,rn


def prepare_execution_audit(path,head,count,source_path,source_pin,inputs,successor_id,
        witnesses,witness_pin,auditors,auditor_pin,nonce):
    conn=None
    try:
        inputs,witnesses,auditors=copy.deepcopy((inputs,witnesses,auditors))
        event,base,state,rn=_candidate(path,source_path,source_pin,inputs,successor_id,
                                       witnesses,witness_pin,auditors,auditor_pin)
        if type(count) is int and count==0 and head==GENESIS and not Path(path).exists():
            used,pins=set(),set()
        else:
            conn=_open(path,False)
            used,pins=_scan(conn,head,count,base,state,witnesses,auditors,auditor_pin)
        if (count>=MAX_EVENTS or source_pin in pins or rn in used or not remote._hex(nonce)
                or nonce==rn or nonce in used|state["runtime_prior_nonces"]):
            raise ValueError("audit replay or capacity")
        return _deny("execution audit proposal reviewed hold",execution_audit_prepared=True,
                     claim=_claim(event,source_pin,head,count,auditor_pin,nonce))
    except ERRORS:
        return _deny("execution audit preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_execution_audit(path,head,count,source_path,source_pin,inputs,successor_id,
        witnesses,witness_pin,auditors,auditor_pin,nonce,signatures):
    conn=None
    try:
        inputs,witnesses,auditors,signatures=copy.deepcopy((inputs,witnesses,auditors,signatures))
        event,base,state,rn=_candidate(path,source_path,source_pin,inputs,successor_id,
                                       witnesses,witness_pin,auditors,auditor_pin)
        conn=_open(path,True)
        used,pins=_scan(conn,head,count,base,state,witnesses,auditors,auditor_pin)
        if count>=MAX_EVENTS:
            raise ValueError("audit capacity")
        record={"runtime":event,"runtime_sha256":source_pin,
                "claim":_claim(event,source_pin,head,count,auditor_pin,nonce),"signatures":signatures}
        _check(record,base,state,witnesses,auditors,auditor_pin,head,count,used,pins)
        raw=registry._canonical(record)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("audit event capacity")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO runtime_evidence_continuity VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("independent execution audit recorded hold",runtime_continuity_valid=True,
                     execution_audit_recorded=True,independent_execution_audit_valid=True,
                     managed_activation_fenced=True,audit_head_sha256=terminal,
                     audit_event_count=count+1,consumed_challenge_count=len(used),
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("execution audit commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_runtime_continuity(path,head,count,inputs,successor_id,witnesses,witness_pin,auditors,auditor_pin):
    conn=None
    try:
        inputs,witnesses,auditors=copy.deepcopy((inputs,witnesses,auditors))
        runtime._separate(path,inputs)
        if type(count) is not int or not 1<=count<=MAX_EVENTS:
            raise ValueError("nonempty pinned audit required")
        conn=_open(path,False)
        row=conn.execute("SELECT CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END "
                         "FROM runtime_evidence_continuity WHERE seq=1").fetchone()
        if row is None or type(row[0]) is not bytes:
            raise ValueError("missing first audit")
        first=json.loads(row[0])
        base,state=_context(inputs,successor_id,first["runtime"]["claim"]["challenge_sha256"],
                           witnesses,witness_pin,auditors,auditor_pin)
        used,pins=_scan(conn,head,count,base,state,witnesses,auditors,auditor_pin)
        return _deny("runtime continuity audited hold",runtime_continuity_valid=True,
                     independent_execution_audit_valid=True,managed_activation_fenced=True,
                     audit_head_sha256=head,audit_event_count=count,consumed_challenge_count=len(used),
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("runtime continuity audit denied")
    finally:
        if conn is not None:
            conn.close()
