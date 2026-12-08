#!/usr/bin/env python3
"""v7.8 offline receiver core with pinned sender reservation and durable receipts."""
import copy
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("distribution_v77",
    Path(__file__).with_name("rfc3161_authenticated_quarantine_distribution.py"))
distribution=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(distribution)
replica,remote,registry=distribution.replica,distribution.remote,distribution.registry
ERRORS=distribution.ERRORS
DOMAIN=b"PALACO-QUARANTINE-RECEIVER-LEDGER-V7.8\x00"
ATTEST_DOMAIN=b"PALACO-QUARANTINE-RECEIVER-ENFORCEMENT-V7.8\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,14*1024*1024
DIRECTORY=re.compile(r"palaco-quarantine-[a-zA-Z0-9_]{8}\Z")
SCHEMA="""CREATE TABLE IF NOT EXISTS quarantine_receiver(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS quarantine_receiver_no_update BEFORE UPDATE ON quarantine_receiver
    BEGIN SELECT RAISE(ABORT, 'immutable receiver evidence'); END;
    CREATE TRIGGER IF NOT EXISTS quarantine_receiver_no_delete BEFORE DELETE ON quarantine_receiver
    BEGIN SELECT RAISE(ABORT, 'immutable receiver evidence'); END;"""


def _deny(reason,**fields):
    return {**distribution._deny(reason),"receiver_journal_valid":False,
            "receiver_receipt_issued":False,"local_enforcement_attestation_valid":False,
            "receiver_pair_audited":False,**fields}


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


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _parent(parent):
    if (type(parent) is not str or not Path(parent).is_absolute()
            or Path(parent).resolve()!=Path(parent) or not Path(parent).is_dir()):
        raise ValueError("trusted canonical receiver directory required")


def _reserve(event,config,roster,roster_pin,endpoints,policy_pin,sid,used):
    if (type(event) is not dict or set(event)!={"kind","sender_previous","sender_count",
            "sender_reservation_sha256","reservation","recipient"} or event["kind"]!="reserve"
            or event["recipient"]!=sid or sid not in endpoints
            or not remote._hex(event["sender_previous"])
            or type(event["sender_count"]) is not int
            or not 1<=event["sender_count"]<distribution.MAX_EVENTS
            or not remote._hex(event["sender_reservation_sha256"])):
        raise ValueError("invalid pinned sender reservation")
    request=event["reservation"]
    encoded=registry._canonical(request)
    if (not 1<=len(encoded)<=distribution.MAX_BYTES or distribution._hash(
            event["sender_previous"],event["sender_count"],encoded)!=event["sender_reservation_sha256"]):
        raise ValueError("sender reservation anchor mismatch")
    distribution._reserve(request,config,roster,roster_pin,endpoints,policy_pin,used)
    return bytes.fromhex(request["package"])


def _paths(parent,directory):
    if type(directory) is not str or not DIRECTORY.fullmatch(directory):
        raise ValueError("invalid recovery directory identifier")
    folder=Path(parent)/directory
    if folder.resolve()!=folder or not folder.is_dir():
        raise ValueError("missing private reconstruction")
    return [str(folder/name) for name in ("view-a.sqlite","view-b.sqlite")]


def _attestation(event,reservation_head,directory,config,policy_pin,sid):
    return {"schema_version":"7.8.0","recipient":sid,"policy_sha256":policy_pin,
            "sender_reservation_sha256":event["sender_reservation_sha256"],
            "receiver_reservation_sha256":reservation_head,
            "receipt":distribution._claim(sid,event["reservation"],config,policy_pin),
            "reconstruction_id":directory,"quarantine_required":True,
            "verified_write_fence_count":12}


def _complete(event,pending,parent,config,roster,policy_pin,sid,audit_pair):
    if (type(event) is not dict or set(event)!={"kind","reservation_sha256","directory",
            "receipt_signature","attestation_signature"} or event["kind"]!="complete"
            or event["reservation_sha256"]!=pending[0]):
        raise ValueError("invalid completion")
    reserve=pending[1]
    att=_attestation(reserve,pending[0],event["directory"],config,policy_pin,sid)
    distribution._receipt(sid,reserve["reservation"],config,policy_pin,roster,event["receipt_signature"])
    sig=event["attestation_signature"]
    if type(sig) is not str or not registry.HEX128.fullmatch(sig):
        raise ValueError("invalid attestation signature")
    remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(roster["keys"][sid])).verify(
        bytes.fromhex(sig),ATTEST_DOMAIN+registry._canonical(att))
    if audit_pair:
        paths=_paths(parent,event["directory"])
        raw=bytes.fromhex(reserve["reservation"]["package"])
        if replica._capture(*paths,config)!=raw:
            raise ValueError("receiver pair mismatch")
    return att


def _scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid):
    _parent(parent)
    distribution._check_policy(config,roster,roster_pin,endpoints,policy_pin)
    if (sid not in roster["keys"] or not remote._hex(head)
            or type(count) is not int or not 0<=count<=MAX_EVENTS):
        raise ValueError("invalid receiver anchor")
    previous,actual,pending,completed=GENESIS,0,None,0
    used=set()
    directories=set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=14680064 THEN raw ELSE NULL END,digest "
            "FROM quarantine_receiver ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=size<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("receiver journal chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if type(event) is not dict or registry._canonical(event)!=raw:
            raise ValueError("noncanonical receiver event")
        if event.get("kind")=="reserve":
            if pending is not None:
                raise ValueError("unfinished receiver reservation")
            _reserve(event,config,roster,roster_pin,endpoints,policy_pin,sid,used)
            pending=(digest,event)
        elif event.get("kind")=="complete":
            if pending is None or event["directory"] in directories:
                raise ValueError("unbound or repeated reconstruction")
            _complete(event,pending,parent,config,roster,policy_pin,sid,True)
            directories.add(event["directory"])
            pending=None
            completed+=1
        elif event.get("kind")=="abandon":
            if (pending is None or set(event)!={"kind","reservation_sha256"}
                    or event["reservation_sha256"]!=pending[0]):
                raise ValueError("unbound abandonment")
            pending=None
        else:
            raise ValueError("unknown receiver event")
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent receiver terminal anchor mismatch")
    return pending,used,completed


def _append(conn,head,count,event):
    raw=registry._canonical(event)
    if count>=MAX_EVENTS or not 1<=len(raw)<=MAX_BYTES:
        raise ValueError("receiver capacity exceeded")
    digest=_hash(head,count+1,raw)
    conn.execute("INSERT INTO quarantine_receiver VALUES (?,?,?,?)",(count+1,head,raw,digest))
    return digest


def receive_quarantine_package(path,head,count,parent,config,roster,roster_pin,endpoints,
        policy_pin,sid,signing_key,raw,request_nonce,reservation,sender_previous,
        sender_count,expected_sender_reservation_pin):
    """Receiver core; authenticated sender reservation pin is an external prerequisite."""
    conn=None
    try:
        config,roster,endpoints,reservation=copy.deepcopy((config,roster,endpoints,reservation))
        replica.handoff._separate(path,config["publication_inputs"])
        _parent(parent)
        distribution._check_policy(config,roster,roster_pin,endpoints,policy_pin)
        if (sid not in roster["keys"] or signing_key.public_key().public_bytes_raw().hex()!=roster["keys"][sid]
                or type(raw) is not bytes or not 1<=len(raw)<=replica.freeze.MAX_SEAL
                or not remote._hex(request_nonce) or reservation["nonces"][sid]!=request_nonce
                or reservation["package"]!=raw.hex()):
            raise ValueError("receiver key, request challenge or package mismatch")
        event={"kind":"reserve","sender_previous":sender_previous,"sender_count":sender_count,
               "sender_reservation_sha256":expected_sender_reservation_pin,
               "reservation":reservation,"recipient":sid}
        conn=_open(path,True)
        pending,used,_=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid)
        if pending is not None or count>MAX_EVENTS-2:
            raise ValueError("pending receiver reservation or capacity")
        _reserve(event,config,roster,roster_pin,endpoints,policy_pin,sid,used)
        receiver_head=_append(conn,head,count,event)
        conn.execute("COMMIT")
    except ERRORS:
        return _deny("receiver reservation denied")
    finally:
        if conn is not None:
            conn.close()
    conn=None
    try:
        out=replica.reconstruct_quarantined_pair(parent,raw,config,roster,roster_pin,
                                                 reservation["nonce"],reservation["signatures"])
        if not out["quarantine_pair_reconstructed"]:
            raise ValueError("receiver reconstruction failed")
        directory=Path(out["recovery_directory"]).name
        paths=_paths(parent,directory)
        if replica._capture(*paths,config)!=raw:
            raise ValueError("receiver re-audit failed")
        claim=distribution._claim(sid,reservation,config,policy_pin)
        att=_attestation(event,receiver_head,directory,config,policy_pin,sid)
        completion={"kind":"complete","reservation_sha256":receiver_head,"directory":directory,
                    "receipt_signature":signing_key.sign(distribution.RECEIPT_DOMAIN+
                        registry._canonical(claim)).hex(),
                    "attestation_signature":signing_key.sign(ATTEST_DOMAIN+registry._canonical(att)).hex()}
        conn=_open(path,True)
        pending,_,_=_scan(conn,receiver_head,count+1,parent,config,roster,roster_pin,endpoints,policy_pin,sid)
        if pending is None or pending[0]!=receiver_head:
            raise ValueError("receiver reservation lost")
        _complete(completion,pending,parent,config,roster,policy_pin,sid,True)
        terminal=_append(conn,receiver_head,count+1,completion)
        conn.execute("COMMIT")
        return _deny("receiver enforcement receipt recorded hold",receiver_journal_valid=True,
                     receiver_receipt_issued=True,local_enforcement_attestation_valid=True,
                     receiver_pair_audited=True,handoff_quarantine_active=True,temporal_quarantine_active=True,
                     receipt_bytes=registry._canonical({"claim":claim,"signature":completion["receipt_signature"]}),
                     enforcement_attestation=att,enforcement_signature=completion["attestation_signature"],
                     receiver_head_sha256=terminal,receiver_event_count=count+2,recovery_paths=paths)
    except ERRORS:
        return _deny("receiver completion unconfirmed; reconcile pending reservation",
                     reservation_sha256=receiver_head,reservation_event_count=count+1)
    finally:
        if conn is not None:
            conn.close()


def abandon_receiver_reservation(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid):
    conn=None
    try:
        config,roster,endpoints=copy.deepcopy((config,roster,endpoints))
        replica.handoff._separate(path,config["publication_inputs"])
        conn=_open(path,True)
        pending,_,_=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid)
        if pending is None or pending[0]!=head:
            raise ValueError("no pending reservation")
        terminal=_append(conn,head,count,{"kind":"abandon","reservation_sha256":head})
        conn.execute("COMMIT")
        return _deny("receiver reservation abandoned hold",receiver_journal_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     receiver_head_sha256=terminal,receiver_event_count=count+1)
    except ERRORS:
        return _deny("receiver abandonment denied")
    finally:
        if conn is not None:
            conn.close()


def audit_quarantine_receiver(path,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid):
    conn=None
    try:
        config,roster,endpoints=copy.deepcopy((config,roster,endpoints))
        replica.handoff._separate(path,config["publication_inputs"])
        conn=_open(path,False)
        pending,used,completed=_scan(conn,head,count,parent,config,roster,roster_pin,endpoints,policy_pin,sid)
        return _deny("receiver evidence audited hold",receiver_journal_valid=True,
                     local_enforcement_attestation_valid=completed>0,receiver_pair_audited=completed>0,
                     consumed_challenge_count=len(used),completed_receipt_count=completed,
                     pending_reservation_sha256=pending[0] if pending else None,
                     handoff_quarantine_active=count>0,temporal_quarantine_active=count>0,
                     receiver_head_sha256=head,receiver_event_count=count)
    except ERRORS:
        return _deny("receiver audit denied")
    finally:
        if conn is not None:
            conn.close()
