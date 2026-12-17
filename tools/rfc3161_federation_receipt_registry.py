#!/usr/bin/env python3
"""v9.6 local receipt registry for one pinned frozen continuity snapshot."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("receipt_v95",
    Path(__file__).with_name("rfc3161_federation_evidence_receipt.py"))
receipt=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(receipt)
remote,registry,evidence=receipt.remote,receipt.registry,receipt.evidence
ERRORS=receipt.ERRORS
DOMAIN=b"PALACO-FEDERATION-RECEIPT-REGISTRY-V9.6\x00"
DIRECTORY_DOMAIN=b"PALACO-FEDERATION-RECIPIENT-DIRECTORY-V9.6\x00"
ROSTER_DOMAIN=b"PALACO-FEDERATION-RECEIPT-REGISTRARS-V9.6\x00"
CLAIM_DOMAIN=b"PALACO-FEDERATION-RECEIPT-REGISTRATION-V9.6\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,672*1024
FIELDS={"head","count","sources","witnesses","witness_pin","overseers","overseer_pin","senders","sender_pin"}
TABLE="CREATE TABLE federation_receipt_registry(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 16), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER receipt_registry_no_"+op.lower()+" BEFORE "+op+
        " ON federation_receipt_registry BEGIN SELECT RAISE(ABORT, 'immutable receipt registry'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**receipt._deny(reason),"receipt_registry_valid":False,
            "registration_claim_prepared":False,"receipt_registration_recorded":False,
            "global_receipt_uniqueness_proven":False,**fields}


def _address(recipient):
    receipt._address(recipient)
    return str(recipient["mundo"])+":"+str(recipient["citadel"])


def _directory(directory,pin):
    if (type(directory) is not dict or not 1<=len(directory)<=MAX_EVENTS
            or not remote._hex(pin) or remote._digest(DIRECTORY_DOMAIN,directory)!=pin):
        raise ValueError("invalid pinned recipient directory")
    ids,keys,orgs=set(),set(),set()
    for address,entry in directory.items():
        if type(entry) is not dict or set(entry)!={"recipient","roster"} or _address(entry["recipient"])!=address:
            raise ValueError("invalid directory entry")
        i,k,o=receipt.rotation._roster(entry["roster"])
        i|=set(entry["roster"]["revoked"])
        if i&ids or k&keys or o&orgs:
            raise ValueError("recipient roles overlap")
        ids.update(i)
        keys.update(k)
        orgs.update(o)
    return ids,keys,orgs


def _read(path,pin):
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        receipt._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=655360 THEN raw ELSE NULL END,digest "
                          "FROM federation_receipt LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid sealed receipt")
        _,raw,digest=rows[0]
        if not remote._hex(pin) or digest!=pin or hashlib.sha256(receipt.DOMAIN+raw).hexdigest()!=pin:
            raise ValueError("independent receipt anchor mismatch")
        e=json.loads(raw)
        if registry._canonical(e)!=raw:
            raise ValueError("noncanonical receipt")
        return e
    finally:
        conn.close()


def _verify(path,event,pin,context,directory,directory_pin,registrars,registrar_pin):
    if type(context) is not dict or set(context)!=FIELDS:
        raise ValueError("invalid pinned continuity context")
    if type(event) is not dict or set(event)!={"package","claim","signatures"}:
        raise ValueError("invalid receipt envelope")
    raw=registry._canonical(event)
    if not 1<=len(raw)<=receipt.MAX_RECEIPT or not remote._hex(pin) or hashlib.sha256(receipt.DOMAIN+raw).hexdigest()!=pin:
        raise ValueError("receipt digest mismatch")
    di,dk,do=_directory(directory,directory_pin)
    c=event["claim"]
    recipient=c["recipient"]
    address=_address(recipient)
    receivers=directory[address]["roster"]
    receiver_pin=remote._digest(receipt.RECEIVER_DOMAIN,receivers)
    a=context
    package_pin,state=receipt._verify_package(event["package"],path,a["head"],a["count"],a["sources"],
        a["witnesses"],a["witness_pin"],a["overseers"],a["overseer_pin"],
        recipient,a["senders"],a["sender_pin"],receivers,receiver_pin)
    expected=receipt._receipt(event["package"],package_pin,state,recipient,receiver_pin,c["challenge_sha256"])
    if registry._canonical(c)!=registry._canonical(expected):
        raise ValueError("receipt claim mismatch")
    evidence._quorum(receivers,event["signatures"],receipt.RECEIPT_DOMAIN,registry._canonical(c))
    ri,rk,ro=receipt.rotation._roster(registrars)
    if (not remote._hex(registrar_pin) or remote._digest(ROSTER_DOMAIN,registrars)!=registrar_pin
            or (ri|set(registrars["revoked"]))&(state["ids"]|di)
            or rk&(state["keys"]|dk) or ro&(state["orgs"]|do)):
        raise ValueError("independent registry quorum required")
    upstream=state["upstream"]|state["checkpoint_nonces"]|state["continuity_nonces"]
    nonces={c["challenge_sha256"],c["distribution_challenge_sha256"]}
    return address,package_pin,upstream,nonces


def _claim(event,pin,package_pin,head,count,directory_pin,registrar_pin,nonce):
    c=event["claim"]
    return {"schema_version":"9.6.0","receipt_sha256":pin,"package_sha256":package_pin,
            "recipient":c["recipient"],"continuity_head_sha256":c["continuity_head_sha256"],
            "continuity_event_count":c["continuity_event_count"],
            "retirement_sha256":c["retirement_sha256"],"directory_sha256":directory_pin,
            "registrar_roster_sha256":registrar_pin,"previous_registry_sha256":head,
            "previous_registry_count":count,"challenge_sha256":nonce,
            "authorization_granted":False,"quarantine_required":True}


def _check(event,path,context,directory,directory_pin,registrars,registrar_pin,head,count,addresses,used):
    if type(event) is not dict or set(event)!={"receipt","receipt_sha256","claim","signatures"}:
        raise ValueError("invalid registry event")
    e,pin=event["receipt"],event["receipt_sha256"]
    address,package_pin,upstream,nonces=_verify(path,e,pin,context,directory,directory_pin,registrars,registrar_pin)
    nonce=event["claim"]["challenge_sha256"]
    if (address in addresses or nonces&used or not remote._hex(nonce)
            or nonce in used|upstream|nonces or used&upstream):
        raise ValueError("duplicate delivery or challenge replay")
    c=_claim(e,pin,package_pin,head,count,directory_pin,registrar_pin,nonce)
    if registry._canonical(event["claim"])!=registry._canonical(c):
        raise ValueError("registration binding mismatch")
    evidence._quorum(registrars,event["signatures"],CLAIM_DOMAIN,registry._canonical(c))
    addresses.add(address)
    used.update(nonces|{nonce})


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"federation_receipt_registry":TABLE}
    expected.update({"receipt_registry_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("receipt registry schema mismatch")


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


def _scan(conn,path,head,count,context,directory,directory_pin,registrars,registrar_pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid independent registry anchors")
    addresses,used=set(),set()
    if count==0 and head==GENESIS and _empty(conn):
        return addresses,used
    _schema(conn)
    previous,actual=GENESIS,0
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=688128 THEN raw ELSE NULL END,digest "
            "FROM federation_receipt_registry ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("registry chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical registry event")
        _check(event,path,context,directory,directory_pin,registrars,registrar_pin,previous,actual,addresses,used)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent registry terminal mismatch")
    return addresses,used


def _candidate(path,source_path,pin,context,directory,directory_pin,registrars,registrar_pin):
    evidence._separate(path,source_path)
    receipt._separate(path,context["sources"])
    receipt._separate(source_path,context["sources"])
    e=_read(source_path,pin)
    address,package_pin,upstream,nonces=_verify(path,e,pin,context,directory,directory_pin,registrars,registrar_pin)
    return e,address,package_pin,upstream,nonces


def prepare_registration(path,head,count,source_path,receipt_pin,context,directory,directory_pin,
                         registrars,registrar_pin,nonce):
    conn=None
    try:
        context,directory,registrars=copy.deepcopy((context,directory,registrars))
        e,address,package_pin,upstream,nonces=_candidate(path,source_path,receipt_pin,context,directory,
                                                        directory_pin,registrars,registrar_pin)
        genesis=type(count) is int and count==0 and head==GENESIS
        if genesis and not Path(path).exists():
            addresses,used=set(),set()
        else:
            conn=_open(path,False,genesis)
            addresses,used=_scan(conn,path,head,count,context,directory,directory_pin,registrars,registrar_pin)
        if (count>=MAX_EVENTS or address in addresses or nonces&used or used&upstream
                or not remote._hex(nonce) or nonce in used|upstream|nonces):
            raise ValueError("duplicate registration or challenge")
        return _deny("registration prepared hold",registration_claim_prepared=True,
                     claim=_claim(e,receipt_pin,package_pin,head,count,directory_pin,registrar_pin,nonce))
    except ERRORS:
        return _deny("registration preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_registration(path,head,count,source_path,receipt_pin,context,directory,directory_pin,
                        registrars,registrar_pin,nonce,signatures):
    conn=None
    try:
        context,directory,registrars,signatures=copy.deepcopy((context,directory,registrars,signatures))
        e,address,package_pin,upstream,nonces=_candidate(path,source_path,receipt_pin,context,directory,
                                                        directory_pin,registrars,registrar_pin)
        genesis=type(count) is int and count==0 and head==GENESIS
        conn=_open(path,True,genesis)
        addresses,used=_scan(conn,path,head,count,context,directory,directory_pin,registrars,registrar_pin)
        if count>=MAX_EVENTS:
            raise ValueError("registry capacity")
        event={"receipt":e,"receipt_sha256":receipt_pin,"claim":_claim(e,receipt_pin,package_pin,head,count,
                    directory_pin,registrar_pin,nonce),"signatures":signatures}
        _check(event,path,context,directory,directory_pin,registrars,registrar_pin,head,count,addresses,used)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("registry event capacity")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO federation_receipt_registry VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _result(terminal,count+1,addresses,receipt_registration_recorded=True)
    except ERRORS:
        return _deny("registration commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _result(head,count,addresses,**fields):
    return _deny("receipt registry verified hold",receipt_registry_valid=True,
                 registry_head_sha256=head,registry_event_count=count,
                 registered_addresses=sorted(addresses),federation_conflict_frozen=True,
                 handoff_quarantine_active=True,**fields)


def audit_receipt_registry(path,head,count,context,directory,directory_pin,registrars,registrar_pin):
    conn=None
    try:
        context,directory,registrars=copy.deepcopy((context,directory,registrars))
        receipt._separate(path,context["sources"])
        if type(count) is not int or count<1:
            raise ValueError("empty receipt registry")
        conn=_open(path,False)
        addresses,_=_scan(conn,path,head,count,context,directory,directory_pin,registrars,registrar_pin)
        return _result(head,count,addresses)
    except ERRORS:
        return _deny("receipt registry audit denied")
    finally:
        if conn is not None:
            conn.close()
