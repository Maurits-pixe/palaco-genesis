#!/usr/bin/env python3
"""v8.0 managed receiver journal and durable reconciliation; HOLD only."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("authorization_v79",
    Path(__file__).with_name("rfc3161_sender_authorization_receiver_reconciliation.py"))
auth=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(auth)
receiver,distribution,replica,remote,registry=auth.receiver,auth.distribution,auth.replica,auth.remote,auth.registry
ERRORS=auth.ERRORS
DOMAIN=b"PALACO-MANAGED-RECEIVER-LEDGER-V8.0\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,15*1024*1024
TABLE="CREATE TABLE managed_receiver(seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
LEGACY="CREATE TABLE quarantine_receiver(seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCE="CREATE TRIGGER managed_legacy_fence BEFORE INSERT ON quarantine_receiver BEGIN SELECT RAISE(ABORT, 'managed authorization required'); END"
UPDATE="CREATE TRIGGER managed_no_update BEFORE UPDATE ON managed_receiver BEGIN SELECT RAISE(ABORT, 'immutable managed evidence'); END"
DELETE="CREATE TRIGGER managed_no_delete BEFORE DELETE ON managed_receiver BEGIN SELECT RAISE(ABORT, 'immutable managed evidence'); END"
OBJECTS={"managed_receiver":TABLE,"quarantine_receiver":LEGACY,"managed_legacy_fence":FENCE,
         "managed_no_update":UPDATE,"managed_no_delete":DELETE}


def _deny(reason,**fields):
    return {**auth._deny(reason),"managed_receiver_valid":False,"managed_admission_recorded":False,
            "durable_reconciliation_recorded":False,"legacy_writer_fenced":False,**fields}


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    # Old v7.8 _open may install its own two immutable triggers before its
    # INSERT fails. Permit only their exact known definitions.
    for name in ("quarantine_receiver_no_update","quarantine_receiver_no_delete"):
        if name in actual:
            op="UPDATE" if name.endswith("update") else "DELETE"
            expected="CREATE TRIGGER "+name+" BEFORE "+op+" ON quarantine_receiver\n    BEGIN SELECT RAISE(ABORT, 'immutable receiver evidence'); END"
            if actual.pop(name)!=expected:
                raise ValueError("unexpected legacy trigger")
    if actual!=OBJECTS or conn.execute("SELECT COUNT(*) FROM quarantine_receiver").fetchone()[0]:
        raise ValueError("managed schema or legacy fence mismatch")


def _open(path,write):
    conn=sqlite3.connect(path if write else Path(path).resolve().as_uri()+"?mode=ro",
                         uri=not write,isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if write and not conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            for sql in OBJECTS.values():
                conn.execute(sql)
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _append(conn,head,count,event):
    raw=registry._canonical(event)
    if count>=MAX_EVENTS or not 1<=len(raw)<=MAX_BYTES:
        raise ValueError("managed journal capacity")
    digest=_hash(head,count+1,raw)
    conn.execute("INSERT INTO managed_receiver VALUES (?,?,?,?)",(count+1,head,raw,digest))
    return digest


def _authorization(event,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin):
    if (type(event) is not dict or set(event)!={"kind","reservation","authority_pin","signatures"}
            or event["kind"]!="reserve" or event["authority_pin"]!=authority_pin):
        raise ValueError("missing managed authorization")
    return auth._verify(event["reservation"],config,roster,roster_pin,endpoints,policy_pin,sid,
                        authority,authority_pin,event["signatures"])


def _reconciliation(event,completed,head,count,used,config,roster,policy_pin,sid,authority_pin):
    if (type(event) is not dict or set(event)!={"kind","sender_reservation_sha256","nonce","signature"}
            or event["kind"]!="reconcile" or not remote._hex(event["nonce"])
            or event["nonce"] in used):
        raise ValueError("invalid or reused reconciliation challenge")
    reserve,completion,att=completed[event["sender_reservation_sha256"]]
    claim=auth._reconciliation_claim(reserve,completion,att,head,count,policy_pin,authority_pin,event["nonce"])
    sig=event["signature"]
    if type(sig) is not str or not registry.HEX128.fullmatch(sig):
        raise ValueError("invalid reconciliation signature")
    remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(roster["keys"][sid])).verify(
        bytes.fromhex(sig),auth.RECONCILE_DOMAIN+registry._canonical(claim))
    used.add(event["nonce"])
    return claim


def _scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin):
    receiver._parent(parent)
    distribution._check_policy(config,roster,roster_pin,endpoints,policy_pin)
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS
            or sid not in roster["keys"] or not remote._hex(authority_pin)
            or remote._digest(auth.ROSTER_DOMAIN,authority)!=authority_pin):
        raise ValueError("invalid managed anchors")
    previous,actual,pending=GENESIS,0,None
    used,upstream,dirs=set(),set(),set()
    completed={}
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=15728640 THEN raw ELSE NULL END,digest FROM managed_receiver ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=size<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("managed chain mismatch")
        event=json.loads(raw)
        if type(event) is not dict or registry._canonical(event)!=raw:
            raise ValueError("noncanonical managed event")
        kind=event.get("kind")
        if kind=="reserve":
            if pending is not None:
                raise ValueError("pending managed reservation")
            _,all_nonces=_authorization(event,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
            request=event["reservation"]["reservation"]
            fresh=set(request["nonces"].values())|{request["nonce"]}
            source=all_nonces-fresh
            if fresh.intersection(used|upstream) or source.intersection(used):
                raise ValueError("cross-operation nonce replay")
            upstream.update(source)
            used.update(fresh)
            pending=(digest,event["reservation"])
        elif kind=="complete":
            if pending is None or event["directory"] in dirs:
                raise ValueError("unbound completion")
            att=receiver._complete(event,pending,parent,config,roster,policy_pin,sid,True)
            key=pending[1]["sender_reservation_sha256"]
            if key in completed:
                raise ValueError("duplicate sender reservation")
            completed[key]=(pending[1],event,att)
            dirs.add(event["directory"])
            pending=None
        elif kind=="abandon":
            if pending is None or set(event)!={"kind","reservation_sha256"} or event["reservation_sha256"]!=pending[0]:
                raise ValueError("unbound abandonment")
            pending=None
        elif kind=="reconcile":
            if pending is not None or event["nonce"] in upstream:
                raise ValueError("pending or historical challenge")
            _reconciliation(event,completed,previous,actual,used,config,roster,policy_pin,sid,authority_pin)
        else:
            raise ValueError("unknown managed event")
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("managed terminal anchor mismatch")
    return pending,used,upstream,completed


def _separate(path,config):
    replica.handoff._separate(path,config["publication_inputs"])


def receive_managed_quarantine(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,
        sid,signing_key,event,authority,authority_pin,signatures):
    conn=None
    try:
        config,roster,endpoints,event,authority,signatures=copy.deepcopy(
            (config,roster,endpoints,event,authority,signatures))
        _separate(path,config)
        if signing_key.public_key().public_bytes_raw().hex()!=roster["keys"][sid]:
            raise ValueError("wrong receiver key")
        record={"kind":"reserve","reservation":event,"authority_pin":authority_pin,"signatures":signatures}
        raw,all_nonces=_authorization(record,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        conn=_open(path,True)
        pending,used,upstream,_=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        request=event["reservation"]
        fresh=set(request["nonces"].values())|{request["nonce"]}
        if (pending is not None or count>MAX_EVENTS-2 or fresh.intersection(used|upstream)
                or (all_nonces-fresh).intersection(used)):
            raise ValueError("pending, capacity or replay")
        reserved=_append(conn,head,count,record)
        conn.execute("COMMIT")
    except ERRORS:
        return _deny("managed admission denied")
    finally:
        if conn is not None:
            conn.close()
    conn=None
    try:
        result=replica.reconstruct_quarantined_pair(parent,raw,config,roster,roster_pin,
                                                    request["nonce"],request["signatures"])
        if not result["quarantine_pair_reconstructed"]:
            raise ValueError("reconstruction failed")
        directory=Path(result["recovery_directory"]).name
        claim=distribution._claim(sid,request,config,policy_pin)
        att=receiver._attestation(event,reserved,directory,config,policy_pin,sid)
        completion={"kind":"complete","reservation_sha256":reserved,"directory":directory,
                    "receipt_signature":signing_key.sign(distribution.RECEIPT_DOMAIN+registry._canonical(claim)).hex(),
                    "attestation_signature":signing_key.sign(receiver.ATTEST_DOMAIN+registry._canonical(att)).hex()}
        conn=_open(path,True)
        pending,_,_,_=_scan(conn,reserved,count+1,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        if pending is None or pending[0]!=reserved:
            raise ValueError("reservation lost")
        receiver._complete(completion,pending,parent,config,roster,policy_pin,sid,True)
        terminal=_append(conn,reserved,count+1,completion)
        conn.execute("COMMIT")
        return _deny("managed receipt committed hold",managed_receiver_valid=True,
                     managed_admission_recorded=True,legacy_writer_fenced=True,receiver_receipt_issued=True,
                     sender_reservation_authorization_valid=True,local_enforcement_attestation_valid=True,
                     receipt_bytes=registry._canonical({"claim":claim,"signature":completion["receipt_signature"]}),
                     enforcement_attestation=att,receiver_head_sha256=terminal,receiver_event_count=count+2,
                     recovery_paths=receiver._paths(parent,directory),handoff_quarantine_active=True)
    except ERRORS:
        return _deny("managed completion unconfirmed",reservation_sha256=reserved,reservation_event_count=count+1)
    finally:
        if conn is not None:
            conn.close()


def reconcile_managed_receipt(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,
        sid,signing_key,authority,authority_pin,sender_reservation_pin,nonce):
    conn=None
    try:
        config,roster,endpoints,authority=copy.deepcopy((config,roster,endpoints,authority))
        _separate(path,config)
        if signing_key.public_key().public_bytes_raw().hex()!=roster["keys"][sid]:
            raise ValueError("wrong receiver key")
        conn=_open(path,True)
        pending,used,upstream,completed=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        if pending is not None or not remote._hex(nonce) or nonce in used|upstream:
            raise ValueError("pending or consumed challenge")
        reserve,completion,att=completed[sender_reservation_pin]
        claim=auth._reconciliation_claim(reserve,completion,att,head,count,policy_pin,authority_pin,nonce)
        sig=signing_key.sign(auth.RECONCILE_DOMAIN+registry._canonical(claim)).hex()
        event={"kind":"reconcile","sender_reservation_sha256":sender_reservation_pin,"nonce":nonce,"signature":sig}
        _reconciliation(event,completed,head,count,used,config,roster,policy_pin,sid,authority_pin)
        terminal=_append(conn,head,count,event)
        conn.execute("COMMIT")
        receipt={"claim":distribution._claim(sid,reserve["reservation"],config,policy_pin),
                 "signature":completion["receipt_signature"]}
        return _deny("durable reconciliation committed hold",managed_receiver_valid=True,
                     durable_reconciliation_recorded=True,original_receipt_reconciled=True,
                     legacy_writer_fenced=True,receipt_bytes=registry._canonical(receipt),
                     enforcement_attestation=att,completion=completion,reconciliation_claim=claim,
                     reconciliation_signature=sig,receiver_head_sha256=terminal,receiver_event_count=count+1,
                     handoff_quarantine_active=True)
    except ERRORS:
        return _deny("managed reconciliation denied")
    finally:
        if conn is not None:
            conn.close()


def abandon_managed_reservation(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin):
    conn=None
    try:
        config,roster,endpoints,authority=copy.deepcopy((config,roster,endpoints,authority))
        _separate(path,config)
        conn=_open(path,True)
        pending,_,_,_=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        if pending is None or pending[0]!=head:
            raise ValueError("no pending managed reservation")
        terminal=_append(conn,head,count,{"kind":"abandon","reservation_sha256":head})
        conn.execute("COMMIT")
        return _deny("managed reservation abandoned hold",managed_receiver_valid=True,
                     legacy_writer_fenced=True,receiver_head_sha256=terminal,receiver_event_count=count+1)
    except ERRORS:
        return _deny("managed abandonment denied")
    finally:
        if conn is not None:
            conn.close()


def audit_managed_receiver(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin):
    conn=None
    try:
        config,roster,endpoints,authority=copy.deepcopy((config,roster,endpoints,authority))
        _separate(path,config)
        conn=_open(path,False)
        pending,used,_,completed=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin)
        return _deny("managed receiver audited hold",managed_receiver_valid=True,legacy_writer_fenced=True,
                     consumed_challenge_count=len(used),completed_receipt_count=len(completed),
                     pending_reservation_sha256=pending[0] if pending else None,
                     receiver_head_sha256=head,receiver_event_count=count,
                     handoff_quarantine_active=count>0)
    except ERRORS:
        return _deny("managed receiver audit denied")
    finally:
        if conn is not None:
            conn.close()
