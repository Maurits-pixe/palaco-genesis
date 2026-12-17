#!/usr/bin/env python3
"""v8.5 durable checkpoint succession with sticky historical conflict evidence."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("checkpoint_v84",
    Path(__file__).with_name("rfc3161_successor_cross_registry_checkpoint.py"))
checkpoint=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checkpoint)
remote,registry,evidence=checkpoint.remote,checkpoint.registry,checkpoint.evidence
ERRORS=checkpoint.ERRORS
DOMAIN=b"PALACO-SUCCESSOR-CHECKPOINT-CONTINUITY-V8.5\x00"
ROSTER_DOMAIN=b"PALACO-CHECKPOINT-PROPAGATION-WITNESSES-V8.5\x00"
CLAIM_DOMAIN=b"PALACO-CHECKPOINT-PROPAGATION-CLAIM-V8.5\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=4,142*1024*1024
TABLE="CREATE TABLE checkpoint_continuity(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 4), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER continuity_no_"+op.lower()+" BEFORE "+op+
        " ON checkpoint_continuity BEGIN SELECT RAISE(ABORT, 'immutable checkpoint continuity'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**checkpoint._deny(reason),"checkpoint_continuity_valid":False,
            "checkpoint_successor_recorded":False,"historical_conflict_retained":False,
            "historical_divergence_retained":False,"external_conflict_propagation_proven":False,**fields}


def _separate(path,origin):
    checkpoint.successor.archive.replica.handoff._separate(path,origin["config"]["publication_inputs"])


def _read(path,pin):
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        checkpoint._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=146800640 THEN raw ELSE NULL END,digest "
                          "FROM successor_checkpoint LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid source checkpoint")
        _,raw,digest=rows[0]
        if (not remote._hex(pin) or pin!=digest
                or hashlib.sha256(checkpoint.DOMAIN+raw).hexdigest()!=pin):
            raise ValueError("source checkpoint pin mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical source checkpoint")
        return event
    finally:
        conn.close()


def _state():
    return {"heads":{},"identities":set(),"ids":set(),"keys":set(),"orgs":set(),
            "upstream":set(),"checkpoint_nonces":set(),"propagation_nonces":set(),
            "pins":set(),"conflict":False,"divergence":False,"frozen":False}


def _advance(state,event,pin,origin,registrars,registrar_pin,witnesses,witness_pin):
    raw=registry._canonical(event)
    if (not 1<=len(raw)<=checkpoint.MAX_BYTES or not remote._hex(pin)
            or hashlib.sha256(checkpoint.DOMAIN+raw).hexdigest()!=pin or pin in state["pins"]):
        raise ValueError("invalid or duplicate checkpoint")
    c,d,f=checkpoint._verify(event,origin,registrars,registrar_pin,witnesses,witness_pin)
    next_state=copy.deepcopy(state)
    nonce=event["claim"]["challenge_sha256"]
    if nonce in state["checkpoint_nonces"]|state["propagation_nonces"]|state["upstream"]:
        raise ValueError("checkpoint challenge replay")
    for view in event["views"]:
        heads,identities,ids,keys,orgs,used=checkpoint._replay(view,origin,registrars,registrar_pin)
        if used.intersection(state["propagation_nonces"]|state["checkpoint_nonces"]):
            raise ValueError("historical challenge role collision")
        for index,h in enumerate(heads,1):
            values=next_state["heads"].setdefault(index,set())
            values.add(h)
            if len(values)>1:
                next_state["divergence"]=True
        next_state["identities"].update(identities)
        next_state["ids"].update(ids)
        next_state["keys"].update(keys)
        next_state["orgs"].update(orgs)
        next_state["upstream"].update(used)
    next_state["ids"].update(witnesses["keys"])
    next_state["keys"].update(witnesses["keys"].values())
    next_state["orgs"].update(witnesses["organizations"].values())
    next_state["checkpoint_nonces"].add(nonce)
    next_state["pins"].add(pin)
    next_state["conflict"] |= c or len(next_state["identities"])>1
    next_state["divergence"] |= d
    next_state["frozen"] |= f or next_state["conflict"] or next_state["divergence"]
    return next_state


def _claim(state,pin,origin,registrar_pin,witness_pin,propagation_pin,head,count,nonce):
    return {"schema_version":"8.5.0","checkpoint_sha256":pin,
            "sender_head_sha256":origin["head"],"closure_sha256":origin["closure_pin"],
            "registrar_roster_sha256":registrar_pin,"checkpoint_roster_sha256":witness_pin,
            "propagation_roster_sha256":propagation_pin,"previous_continuity_sha256":head,
            "previous_continuity_count":count,"challenge_sha256":nonce,
            "historical_conflict_retained":state["conflict"],
            "historical_divergence_retained":state["divergence"],
            "successor_registry_frozen":state["frozen"],
            "blocked_successor_ids":sorted({v[0] for v in state["identities"]}) if state["frozen"] else [],
            "quarantine_required":True}


def _check(event,state,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
           propagators,propagation_pin):
    if (type(event) is not dict or set(event)!={"checkpoint","checkpoint_sha256","claim","signatures"}
            or not remote._hex(propagation_pin)
            or remote._digest(ROSTER_DOMAIN,propagators)!=propagation_pin):
        raise ValueError("invalid propagation envelope")
    pin=event["checkpoint_sha256"]
    updated=_advance(state,event["checkpoint"],pin,origin,registrars,registrar_pin,witnesses,witness_pin)
    nonce=event["claim"]["challenge_sha256"]
    if (not remote._hex(nonce)
            or nonce in updated["upstream"]|updated["checkpoint_nonces"]|updated["propagation_nonces"]
            or set(propagators["keys"]).intersection(updated["ids"])
            or registry._canonical(event["claim"])!=registry._canonical(
                _claim(updated,pin,origin,registrar_pin,witness_pin,propagation_pin,head,count,nonce))):
        raise ValueError("propagation role, replay or binding mismatch")
    evidence._quorum(propagators,event["signatures"],CLAIM_DOMAIN,
                     registry._canonical(event["claim"]),updated["keys"],updated["orgs"])
    updated["propagation_nonces"].add(nonce)
    return updated


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"checkpoint_continuity":TABLE}
    expected.update({"continuity_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("continuity schema mismatch")


def _open(path,write,*,allow_empty_genesis=False):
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
        if not (not write and allow_empty_genesis and not conn.execute(
                "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone()):
            _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,propagators,propagation_pin):
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS
            or not remote._hex(propagation_pin) or remote._digest(ROSTER_DOMAIN,propagators)!=propagation_pin):
        raise ValueError("invalid continuity anchors")
    state=_state()
    previous,actual=GENESIS,0
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=148897792 THEN raw ELSE NULL END,digest "
            "FROM checkpoint_continuity ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("continuity chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical continuity event")
        state=_check(event,state,previous,actual,origin,registrars,registrar_pin,
                     witnesses,witness_pin,propagators,propagation_pin)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent terminal anchor mismatch")
    return state


def _result(state,head,count,**fields):
    return _deny("checkpoint continuity verified hold",checkpoint_continuity_valid=True,
                 historical_conflict_retained=state["conflict"],historical_divergence_retained=state["divergence"],
                 successor_registry_frozen=state["frozen"],handoff_quarantine_active=True,
                 temporal_quarantine_active=True,
                 blocked_successor_ids=sorted({v[0] for v in state["identities"]}) if state["frozen"] else [],
                 continuity_head_sha256=head,continuity_event_count=count,**fields)


def prepare_checkpoint_successor(path,head,count,source_path,source_pin,origin,registrars,
        registrar_pin,witnesses,witness_pin,propagators,propagation_pin,nonce):
    conn=None
    try:
        origin,registrars,witnesses,propagators=copy.deepcopy((origin,registrars,witnesses,propagators))
        _separate(path,origin)
        _separate(source_path,origin)
        evidence._separate(path,source_path)
        genesis=type(count) is int and count==0 and head==GENESIS
        if genesis and not Path(path).exists():
            state=_state()
        else:
            conn=_open(path,False,allow_empty_genesis=genesis)
            if genesis and not conn.execute(
                    "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
                state=_state()
            else:
                state=_scan(conn,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
                            propagators,propagation_pin)
        if count>=MAX_EVENTS:
            raise ValueError("continuity capacity")
        event=_read(source_path,source_pin)
        state=_advance(state,event,source_pin,origin,registrars,registrar_pin,witnesses,witness_pin)
        if (not remote._hex(nonce) or nonce in state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]
                or not remote._hex(propagation_pin) or remote._digest(ROSTER_DOMAIN,propagators)!=propagation_pin
                or set(propagators["keys"]).intersection(state["ids"])
                or set(propagators["keys"].values()).intersection(state["keys"])
                or set(propagators["organizations"].values()).intersection(state["orgs"])):
            raise ValueError("invalid proposed propagation")
        return _deny("checkpoint successor prepared hold",proposal_valid=True,
                     claim=_claim(state,source_pin,origin,registrar_pin,witness_pin,propagation_pin,head,count,nonce))
    except ERRORS:
        return _deny("checkpoint successor preparation denied",proposal_valid=False)
    finally:
        if conn is not None:
            conn.close()


def record_checkpoint_successor(path,head,count,source_path,source_pin,origin,registrars,
        registrar_pin,witnesses,witness_pin,propagators,propagation_pin,nonce,signatures):
    conn=None
    try:
        origin,registrars,witnesses,propagators,signatures=copy.deepcopy(
            (origin,registrars,witnesses,propagators,signatures))
        _separate(path,origin)
        _separate(source_path,origin)
        evidence._separate(path,source_path)
        source=_read(source_path,source_pin)
        conn=_open(path,True)
        state=_scan(conn,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
                    propagators,propagation_pin)
        if count>=MAX_EVENTS:
            raise ValueError("continuity capacity")
        proposed=_advance(state,source,source_pin,origin,registrars,registrar_pin,witnesses,witness_pin)
        event={"checkpoint":source,"checkpoint_sha256":source_pin,
               "claim":_claim(proposed,source_pin,origin,registrar_pin,witness_pin,propagation_pin,head,count,nonce),
               "signatures":signatures}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("continuity event capacity")
        updated=_check(event,state,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
                       propagators,propagation_pin)
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO checkpoint_continuity VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _result(updated,terminal,count+1,checkpoint_successor_recorded=True)
    except ERRORS:
        return _deny("checkpoint successor recording unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_checkpoint_continuity(path,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
                                propagators,propagation_pin):
    conn=None
    try:
        origin,registrars,witnesses,propagators=copy.deepcopy((origin,registrars,witnesses,propagators))
        _separate(path,origin)
        if type(count) is not int or count<1:
            raise ValueError("empty continuity journal")
        conn=_open(path,False)
        state=_scan(conn,head,count,origin,registrars,registrar_pin,witnesses,witness_pin,
                    propagators,propagation_pin)
        return _result(state,head,count)
    except ERRORS:
        return _deny("checkpoint continuity audit denied")
    finally:
        if conn is not None:
            conn.close()
