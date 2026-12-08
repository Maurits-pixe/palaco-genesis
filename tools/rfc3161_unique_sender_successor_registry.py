#!/usr/bin/env python3
"""v8.3 locally unique successor selection and durable competing handoff evidence."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("archive_v82",
    Path(__file__).with_name("rfc3161_sender_succession_archive.py"))
archive=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(archive)
remote,registry,evidence=archive.remote,archive.registry,archive.evidence
ERRORS=archive.ERRORS
DOMAIN=b"PALACO-UNIQUE-SENDER-SUCCESSOR-V8.3\x00"
ROSTER_DOMAIN=b"PALACO-SUCCESSOR-REGISTRARS-V8.3\x00"
CLAIM_DOMAIN=b"PALACO-SUCCESSOR-REGISTRATION-V8.3\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_BYTES=34*1024*1024
FIELDS=("head","count","closure_pin","config","roster","roster_pin","endpoints",
        "policy_pin","authority","authority_pin","receiver_anchors")
SCHEMA="""CREATE TABLE IF NOT EXISTS successor_registry(
    seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 2),
    previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS successor_registry_no_update BEFORE UPDATE ON successor_registry
    BEGIN SELECT RAISE(ABORT, 'immutable successor evidence'); END;
    CREATE TRIGGER IF NOT EXISTS successor_registry_no_delete BEFORE DELETE ON successor_registry
    BEGIN SELECT RAISE(ABORT, 'immutable successor evidence'); END;"""


def _deny(reason,**fields):
    return {**archive._deny(reason),"successor_registry_valid":False,
            "successor_selection_recorded":False,"competing_successor_recorded":False,
            "successor_registry_frozen":False,"global_successor_uniqueness_proven":False,**fields}


def _args(origin):
    if type(origin) is not dict or set(origin)!=set(FIELDS):
        raise ValueError("invalid pinned sender origin")
    return tuple(origin[k] for k in FIELDS)


def _read(path,pin):
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        archive._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=33554432 THEN raw ELSE NULL END,digest "
                          "FROM sender_succession_archive LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid archive")
        _,raw,digest=rows[0]
        if not remote._hex(pin) or digest!=pin or hashlib.sha256(archive.DOMAIN+raw).hexdigest()!=pin:
            raise ValueError("independent archive pin mismatch")
        record=json.loads(raw)
        if registry._canonical(record)!=raw:
            raise ValueError("noncanonical archive")
        return record
    finally:
        conn.close()


def _proposal(proposal,origin):
    if type(proposal) is not dict or set(proposal)!={"archive","archive_sha256","writers","archivists"}:
        raise ValueError("invalid proposal")
    record=proposal["archive"]
    raw=registry._canonical(record)
    if (not 1<=len(raw)<=archive.MAX_BYTES or not remote._hex(proposal["archive_sha256"])
            or hashlib.sha256(archive.DOMAIN+raw).hexdigest()!=proposal["archive_sha256"]):
        raise ValueError("archive digest mismatch")
    c=record["claim"]
    wp,ap=c["successor_writer_roster_sha256"],c["archive_roster_sha256"]
    writers,archivists=proposal["writers"],proposal["archivists"]
    args=_args(origin)
    archive._verify(record,*args,writers,wp,archivists,ap,c["successor_id"],c["successor_policy_sha256"])
    ids,keys,orgs,used=archive._replay(record["snapshot"],*args)
    for roster in (writers,archivists):
        ids.update(roster["keys"])
        keys.update(roster["keys"].values())
        orgs.update(roster["organizations"].values())
    return (c["successor_id"],c["successor_policy_sha256"],wp),ids,keys,orgs,used,c["challenge_sha256"]


def _claim(proposal,head,count,registrar_pin,nonce):
    c=proposal["archive"]["claim"]
    return {"schema_version":"8.3.0","archive_sha256":proposal["archive_sha256"],
            "sender_head_sha256":c["sender_head_sha256"],"closure_sha256":c["closure_sha256"],
            "successor_id":c["successor_id"],"successor_policy_sha256":c["successor_policy_sha256"],
            "writer_roster_sha256":c["successor_writer_roster_sha256"],
            "previous_registry_sha256":head,"previous_registry_count":count,
            "registrar_roster_sha256":registrar_pin,"challenge_sha256":nonce,"quarantine_required":True}


def _check(event,origin,registrars,pin,head,count,prior):
    if (type(event) is not dict or set(event)!={"proposal","claim","signatures"}
            or count>=2 or not remote._hex(pin) or remote._digest(ROSTER_DOMAIN,registrars)!=pin):
        raise ValueError("invalid or frozen registration")
    p=event["proposal"]
    identity,ids,keys,orgs,used,archive_nonce=_proposal(p,origin)
    nonce=event["claim"]["challenge_sha256"]
    if prior is not None:
        old,oi,ok,oo,ou,on,registration_nonce=prior
        if identity==old or archive_nonce==registration_nonce:
            raise ValueError("duplicate successor selection or replay")
        ids.update(oi)
        keys.update(ok)
        orgs.update(oo)
        used.update(ou|{on,registration_nonce})
    if (not remote._hex(nonce) or nonce in used|{archive_nonce}
            or set(registrars["keys"]).intersection(ids)
            or registry._canonical(event["claim"])!=registry._canonical(_claim(p,head,count,pin,nonce))):
        raise ValueError("registration binding, role or nonce mismatch")
    evidence._quorum(registrars,event["signatures"],CLAIM_DOMAIN,
                     registry._canonical(event["claim"]),keys,orgs)
    return identity,ids,keys,orgs,used,archive_nonce,nonce


def _open(path,write):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(SCHEMA)
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,head,count,origin,registrars,pin):
    _args(origin)
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=2
            or not remote._hex(pin) or remote._digest(ROSTER_DOMAIN,registrars)!=pin):
        raise ValueError("invalid registry anchors")
    previous,actual,prior=GENESIS,0,None
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=35651584 THEN raw ELSE NULL END,digest "
            "FROM successor_registry ORDER BY seq"):
        if (actual>=2 or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("registry chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical registry event")
        prior=_check(event,origin,registrars,pin,previous,actual,prior)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("external registry terminal mismatch")
    return prior


def prepare_successor_proposal(archive_path,archive_pin,origin,writers,archivists):
    try:
        origin,writers,archivists=copy.deepcopy((origin,writers,archivists))
        archive.replica.handoff._separate(archive_path,origin["config"]["publication_inputs"])
        p={"archive":_read(archive_path,archive_pin),"archive_sha256":archive_pin,
           "writers":writers,"archivists":archivists}
        _proposal(p,origin)
        return _deny("successor proposal reviewed hold",successor_review_valid=True,proposal=p)
    except ERRORS:
        return _deny("successor proposal denied")


def register_successor(path,head,count,origin,registrars,registrar_pin,
                       archive_path,archive_pin,writers,archivists,nonce,signatures):
    conn=None
    try:
        origin,registrars,writers,archivists,signatures=copy.deepcopy(
            (origin,registrars,writers,archivists,signatures))
        evidence._separate(path,archive_path)
        archive.replica.handoff._separate(path,origin["config"]["publication_inputs"])
        out=prepare_successor_proposal(archive_path,archive_pin,origin,writers,archivists)
        if not out["successor_review_valid"]:
            raise ValueError("invalid proposal")
        p=out["proposal"]
        event={"proposal":p,"claim":_claim(p,head,count,registrar_pin,nonce),"signatures":signatures}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("registration capacity")
        conn=_open(path,True)
        prior=_scan(conn,head,count,origin,registrars,registrar_pin)
        if count==2:
            return _deny("competing succession already frozen",successor_registry_valid=True,
                         successor_registry_frozen=True,handoff_quarantine_active=True)
        _check(event,origin,registrars,registrar_pin,head,count,prior)
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO successor_registry VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("successor evidence recorded hold",successor_registry_valid=True,
                     successor_selection_recorded=count==0,competing_successor_recorded=count==1,
                     successor_registry_frozen=count==1,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,registry_head_sha256=terminal,
                     registry_event_count=count+1)
    except ERRORS:
        return _deny("successor registration denied")
    finally:
        if conn is not None:
            conn.close()


def audit_successor_registry(path,head,count,origin,registrars,registrar_pin):
    conn=None
    try:
        origin,registrars=copy.deepcopy((origin,registrars))
        archive.replica.handoff._separate(path,origin["config"]["publication_inputs"])
        conn=_open(path,False)
        if type(count) is not int or count<1:
            raise ValueError("empty registry")
        _scan(conn,head,count,origin,registrars,registrar_pin)
        return _deny("successor evidence audited hold",successor_registry_valid=True,
                     successor_registry_frozen=count==2,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,registry_head_sha256=head,
                     registry_event_count=count)
    except ERRORS:
        return _deny("successor registry audit denied")
    finally:
        if conn is not None:
            conn.close()
