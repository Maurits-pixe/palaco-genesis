#!/usr/bin/env python3
"""v8.2 sealed sender history archive and successor review, never activation."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("bilateral_v81",
    Path(__file__).with_name("rfc3161_bilateral_sender_finalization.py"))
bilateral=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bilateral)
distribution,replica,remote,registry=bilateral.distribution,bilateral.replica,bilateral.remote,bilateral.registry
auth=bilateral.auth
evidence=replica.evidence
ERRORS=bilateral.ERRORS
DOMAIN=b"PALACO-SENDER-SUCCESSION-ARCHIVE-V8.2\x00"
SNAPSHOT_DOMAIN=b"PALACO-SENDER-ARCHIVE-SNAPSHOT-V8.2\x00"
WRITER_DOMAIN=b"PALACO-SUCCESSOR-WRITERS-V8.2\x00"
ARCHIVE_DOMAIN=b"PALACO-BILATERAL-ARCHIVISTS-V8.2\x00"
HANDOFF_DOMAIN=b"PALACO-SENDER-SUCCESSION-HANDOFF-V8.2\x00"
MAX_BYTES=32*1024*1024
TABLE="CREATE TABLE sender_succession_archive(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER succession_archive_"+op.lower()+" BEFORE "+op+
        " ON sender_succession_archive BEGIN SELECT RAISE(ABORT, 'sealed succession archive'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**bilateral._deny(reason),"sender_archive_valid":False,"sender_succession_recorded":False,
            "successor_review_valid":False,"successor_writer_activated":False,
            "external_archive_custody_proven":False,**fields}


def _replay(snapshot,head,count,closure_pin,config,roster,roster_pin,endpoints,policy_pin,
            authority,authority_pin,receiver_anchors):
    if (type(snapshot) is not dict or set(snapshot)!={"rows","closure"} or type(snapshot["rows"]) is not list
            or type(count) is not int or not 1<=count<=distribution.MAX_EVENTS
            or len(snapshot["rows"])!=count):
        raise ValueError("invalid archive snapshot")
    record=snapshot["closure"]
    if (not remote._hex(closure_pin) or hashlib.sha256(bilateral.DOMAIN+
            registry._canonical(record)).hexdigest()!=closure_pin):
        raise ValueError("closure anchor mismatch")
    conn=sqlite3.connect(":memory:")
    try:
        conn.executescript(distribution.SCHEMA)
        total=0
        for seq,row in enumerate(snapshot["rows"],1):
            if (type(row) is not dict or set(row)!={"seq","previous","raw","digest"}
                    or type(row["seq"]) is not int or row["seq"]!=seq
                    or type(row["raw"]) is not str or len(row["raw"])>2*distribution.MAX_BYTES):
                raise ValueError("invalid archive row")
            total+=len(row["raw"])
            if total>MAX_BYTES:
                raise ValueError("archive budget")
            raw=bytes.fromhex(row["raw"])
            if raw.hex()!=row["raw"]:
                raise ValueError("noncanonical archive row")
            conn.execute("INSERT INTO quarantine_distribution VALUES (?,?,?,?)",
                         (seq,row["previous"],raw,row["digest"]))
        pending,used,_=distribution._scan(conn,head,count,config,roster,roster_pin,endpoints,policy_pin)
        if pending is not None:
            raise ValueError("sender pending")
        pin,kind,receipts=bilateral._verify(conn,record,config,roster,roster_pin,endpoints,
            policy_pin,authority,authority_pin,receiver_anchors,used)
        if kind=="pending":
            _,_,actual,_,status,sigs=bilateral._source(conn,head,count)
            if count!=record["source_count"]+1 or actual!=pin or status!="complete" or sigs!=receipts:
                raise ValueError("closed sender mismatch")
        elif head!=record["source_head"] or count!=record["source_count"]:
            raise ValueError("terminal mismatch")
        _,_,_,request,_,_=bilateral._source(conn,head,count)
        _,_,ids,keys,orgs,upstream=replica._decode(bytes.fromhex(request["package"]),config)
        for role in (roster,authority):
            ids.update(role["keys"])
            keys.update(role["keys"].values())
            orgs.update(role["organizations"].values())
        used.update(upstream)
        used.update(p["nonce"] for p in record["proofs"].values())
        return ids,keys,orgs,used
    finally:
        conn.close()


def _capture(path,head,count,closure_pin,config,roster,roster_pin,endpoints,policy_pin,
             authority,authority_pin,receiver_anchors):
    replica.handoff._separate(path,config["publication_inputs"])
    conn=distribution._open(path,False)
    try:
        record=bilateral._read(conn,closure_pin)
        rows=[]
        total=0
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=13631488 THEN raw ELSE NULL END,digest "
                "FROM quarantine_distribution ORDER BY seq"):
            if type(raw) is not bytes or len(rows)>=distribution.MAX_EVENTS:
                raise ValueError("invalid source")
            total+=2*len(raw)
            if total>MAX_BYTES:
                raise ValueError("archive budget")
            rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
        snapshot={"rows":rows,"closure":record}
        _replay(snapshot,head,count,closure_pin,config,roster,roster_pin,endpoints,policy_pin,
                authority,authority_pin,receiver_anchors)
        return snapshot
    finally:
        conn.close()


def _claim(snapshot,head,count,closure_pin,policy_pin,authority_pin,receiver_anchors,
           writer_pin,archive_pin,successor_id,successor_policy_pin,nonce):
    return {"schema_version":"8.2.0","snapshot_sha256":remote._digest(SNAPSHOT_DOMAIN,snapshot),
            "sender_head_sha256":head,"sender_event_count":count,"closure_sha256":closure_pin,
            "previous_policy_sha256":policy_pin,"previous_authority_sha256":authority_pin,
            "receiver_anchors_sha256":hashlib.sha256(registry._canonical(receiver_anchors)).hexdigest(),
            "successor_id":successor_id,"successor_policy_sha256":successor_policy_pin,
            "successor_writer_roster_sha256":writer_pin,"archive_roster_sha256":archive_pin,
            "challenge_sha256":nonce,"quarantine_required":True}


def _verify(record,head,count,closure_pin,config,roster,roster_pin,endpoints,policy_pin,
            authority,authority_pin,receiver_anchors,writers,writer_pin,archivists,archive_pin,
            successor_id,successor_policy_pin):
    if (type(record) is not dict or set(record)!={"snapshot","claim","old_signatures","writer_signatures","archive_signatures"}
            or not all(remote._hex(x) for x in (writer_pin,archive_pin,successor_id,successor_policy_pin))
            or successor_policy_pin==policy_pin or successor_id in (head,closure_pin)
            or remote._digest(WRITER_DOMAIN,writers)!=writer_pin
            or remote._digest(ARCHIVE_DOMAIN,archivists)!=archive_pin):
        raise ValueError("invalid successor policy")
    ids,keys,orgs,used=_replay(record["snapshot"],head,count,closure_pin,config,roster,roster_pin,
                             endpoints,policy_pin,authority,authority_pin,receiver_anchors)
    nonce=record["claim"]["challenge_sha256"]
    if (not remote._hex(nonce) or nonce in used
            or record["claim"]!=_claim(record["snapshot"],head,count,closure_pin,policy_pin,authority_pin,
                receiver_anchors,writer_pin,archive_pin,successor_id,successor_policy_pin,nonce)):
        raise ValueError("handoff claim mismatch")
    raw=registry._canonical(record["claim"])
    evidence._quorum(authority,record["old_signatures"],HANDOFF_DOMAIN,raw)
    if set(writers["keys"]).intersection(ids):
        raise ValueError("historical writer identity overlap")
    evidence._quorum(writers,record["writer_signatures"],HANDOFF_DOMAIN,raw,keys,orgs)
    ids.update(writers["keys"])
    keys.update(writers["keys"].values())
    orgs.update(writers["organizations"].values())
    if set(archivists["keys"]).intersection(ids):
        raise ValueError("archive identity overlap")
    evidence._quorum(archivists,record["archive_signatures"],HANDOFF_DOMAIN,raw,keys,orgs)


def prepare_sender_archive(path,head,count,closure_pin,config,roster,roster_pin,endpoints,
                           policy_pin,authority,authority_pin,receiver_anchors):
    try:
        args=copy.deepcopy((config,roster,roster_pin,endpoints,policy_pin,authority,authority_pin,receiver_anchors))
        snap=_capture(path,head,count,closure_pin,*args)
        return _deny("sealed sender archive reviewed hold",sender_archive_valid=True,snapshot=snap)
    except ERRORS:
        return _deny("sender archive preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"sender_succession_archive":TABLE}
    expected.update({"succession_archive_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("archive schema mismatch")


def record_sender_succession(path,source_path,head,count,closure_pin,config,roster,roster_pin,endpoints,
        policy_pin,authority,authority_pin,receiver_anchors,writers,writer_pin,archivists,archive_pin,
        successor_id,successor_policy_pin,nonce,old_signatures,writer_signatures,archive_signatures):
    conn=None
    try:
        args=copy.deepcopy((config,roster,roster_pin,endpoints,policy_pin,authority,authority_pin,receiver_anchors))
        writers,archivists,old_signatures,writer_signatures,archive_signatures=copy.deepcopy(
            (writers,archivists,old_signatures,writer_signatures,archive_signatures))
        evidence._separate(path,source_path)
        replica.handoff._separate(path,args[0]["publication_inputs"])
        snap=_capture(source_path,head,count,closure_pin,*args)
        claim=_claim(snap,head,count,closure_pin,policy_pin,authority_pin,args[-1],writer_pin,archive_pin,
                     successor_id,successor_policy_pin,nonce)
        record={"snapshot":snap,"claim":claim,"old_signatures":old_signatures,
                "writer_signatures":writer_signatures,"archive_signatures":archive_signatures}
        raw=registry._canonical(record)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("archive capacity")
        _verify(record,head,count,closure_pin,*args,writers,writer_pin,archivists,archive_pin,
                successor_id,successor_policy_pin)
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
            raise ValueError("archive already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO sender_succession_archive VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("sender succession archive recorded hold",sender_archive_valid=True,
                     sender_succession_recorded=True,successor_review_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     archive_sha256=digest,successor_id=successor_id)
    except ERRORS:
        return _deny("sender succession archive not confirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_sender_succession(path,expected_archive_pin,head,count,closure_pin,config,roster,roster_pin,
        endpoints,policy_pin,authority,authority_pin,receiver_anchors,writers,writer_pin,archivists,
        archive_pin,successor_id,successor_policy_pin):
    conn=None
    try:
        args=copy.deepcopy((config,roster,roster_pin,endpoints,policy_pin,authority,authority_pin,receiver_anchors,
                             writers,writer_pin,archivists,archive_pin,successor_id,successor_policy_pin))
        replica.handoff._separate(path,args[0]["publication_inputs"])
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=33554432 THEN raw ELSE NULL END,digest "
                          "FROM sender_succession_archive LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid archive row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_archive_pin) or digest!=expected_archive_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("external archive pin mismatch")
        record=json.loads(raw)
        if registry._canonical(record)!=raw:
            raise ValueError("noncanonical archive")
        _verify(record,head,count,closure_pin,*args)
        return _deny("sender succession archive audited hold",sender_archive_valid=True,successor_review_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     archive_sha256=digest,successor_id=successor_id)
    except ERRORS:
        return _deny("sender succession audit denied")
    finally:
        if conn is not None:
            conn.close()
