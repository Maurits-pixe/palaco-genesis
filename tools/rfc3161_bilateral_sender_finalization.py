#!/usr/bin/env python3
"""v8.1 bilateral sender closure with independently pinned receiver anchors."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

_spec=importlib.util.spec_from_file_location("managed_v80",
    Path(__file__).with_name("rfc3161_managed_distribution_admission.py"))
managed=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(managed)
auth,distribution,replica,remote,registry=managed.auth,managed.distribution,managed.replica,managed.remote,managed.registry
ERRORS=managed.ERRORS
DOMAIN=b"PALACO-BILATERAL-SENDER-FINALIZATION-V8.1\x00"
MAX_BYTES=262144
TABLE="CREATE TABLE bilateral_finalization(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={
    "bilateral_sender_insert":("INSERT","quarantine_distribution"),
    "bilateral_sender_update":("UPDATE","quarantine_distribution"),
    "bilateral_sender_delete":("DELETE","quarantine_distribution"),
    "bilateral_closure_insert":("INSERT","bilateral_finalization"),
    "bilateral_closure_update":("UPDATE","bilateral_finalization"),
    "bilateral_closure_delete":("DELETE","bilateral_finalization")}


def _deny(reason,**fields):
    return {**managed._deny(reason),"bilateral_finalization_valid":False,
            "bilateral_finalization_recorded":False,"sender_writer_fenced":False,
            "remote_enforcement_claims_valid":False,**fields}


def _sql(name):
    op,table=FENCES[name]
    return "CREATE TRIGGER "+name+" BEFORE "+op+" ON "+table+" BEGIN SELECT RAISE(ABORT, 'bilateral sender closed'); END"


def _source(conn,head,count):
    if type(count) is not int or count<1 or not remote._hex(head):
        raise ValueError("invalid source anchor")
    def row(seq):
        found=conn.execute("SELECT previous,CASE WHEN length(raw)<=13631488 THEN raw ELSE NULL END,digest "
                           "FROM quarantine_distribution WHERE seq=?",(seq,)).fetchone()
        if found is None or type(found[1]) is not bytes:
            raise ValueError("missing source row")
        return found[0],json.loads(found[1]),found[2]
    prev,event,digest=row(count)
    if digest!=head:
        raise ValueError("source anchor mismatch")
    if event["kind"]=="reserve":
        return prev,count,digest,event,"pending",{}
    if event["kind"] not in ("complete","failed","abandon") or count<2:
        raise ValueError("invalid terminal state")
    p,res,d=row(count-1)
    if res["kind"]!="reserve" or d!=event["reservation_sha256"] or prev!=d:
        raise ValueError("unbound source terminal")
    return p,count-1,d,res,event["kind"],event["receipts"]


def _verify(conn,record,config,roster,roster_pin,endpoints,policy_pin,authority,authority_pin,
            receiver_anchors,source_used):
    if (type(record) is not dict or set(record)!={"schema_version","source_head","source_count","authority_pin","proofs"}
            or record["schema_version"]!="8.1.0" or record["authority_pin"]!=authority_pin
            or type(record["proofs"]) is not dict or set(record["proofs"])!=set(endpoints)
            or type(receiver_anchors) is not dict or set(receiver_anchors)!=set(endpoints)):
        raise ValueError("incomplete bilateral roster")
    prev,seq,pin,request,kind,old_receipts=_source(conn,record["source_head"],record["source_count"])
    raw=bytes.fromhex(request["package"])
    upstream=replica._decode(raw,config)[-1]
    used=set(source_used)|upstream
    receipts={}
    for sid in sorted(endpoints):
        p=record["proofs"][sid]
        anchor=receiver_anchors[sid]
        if (type(p) is not dict or set(p)!={"authority_signatures","response","nonce"}
                or type(anchor) is not dict or set(anchor)!={"previous_head","previous_count","head","count"}
                or not all(remote._hex(anchor[k]) for k in ("previous_head","head"))
                or type(anchor["previous_count"]) is not int or type(anchor["count"]) is not int
                or not 2<=anchor["previous_count"]<managed.MAX_EVENTS
                or anchor["count"]!=anchor["previous_count"]+1
                or not remote._hex(p["nonce"]) or p["nonce"] in used):
            raise ValueError("receiver anchor or reconciliation replay")
        used.add(p["nonce"])
        event={"kind":"reserve","sender_previous":prev,"sender_count":seq,
               "sender_reservation_sha256":pin,"reservation":request,"recipient":sid}
        response=copy.deepcopy(p["response"])
        if (type(response) is not dict or type(response.get("receipt_bytes")) is not str
                or len(response["receipt_bytes"])>2*distribution.MAX_RESPONSE):
            raise ValueError("invalid encoded receipt")
        encoded=response["receipt_bytes"]
        response["receipt_bytes"]=bytes.fromhex(encoded)
        if response["receipt_bytes"].hex()!=encoded:
            raise ValueError("noncanonical receipt encoding")
        out=auth.verify_reconciled_receipt(event,config,roster,roster_pin,endpoints,policy_pin,sid,
            authority,authority_pin,p["authority_signatures"],anchor["previous_head"],
            anchor["previous_count"],p["nonce"],response)
        if not out["receiver_reconciliation_valid"]:
            raise ValueError("invalid bilateral proof")
        reconciliation={"kind":"reconcile","sender_reservation_sha256":pin,
                        "nonce":p["nonce"],"signature":response["reconciliation_signature"]}
        if managed._hash(anchor["previous_head"],anchor["count"],
                         registry._canonical(reconciliation))!=anchor["head"]:
            raise ValueError("independent post-reconciliation anchor mismatch")
        sig=response["completion"]["receipt_signature"]
        if sid in old_receipts and old_receipts[sid]!=sig:
            raise ValueError("historical receipt changed")
        receipts[sid]=sig
    return pin,kind,receipts


def _read(conn,expected_pin):
    if conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='bilateral_finalization'").fetchone()!=(TABLE,):
        raise ValueError("missing closure table")
    for name in FENCES:
        if conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",(name,)).fetchone()!=(_sql(name),):
            raise ValueError("missing closure fence")
    rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=262144 THEN raw ELSE NULL END,digest FROM bilateral_finalization LIMIT 2").fetchall()
    if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
        raise ValueError("invalid finalization row")
    _,raw,digest=rows[0]
    if not remote._hex(expected_pin) or digest!=expected_pin or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest:
        raise ValueError("external closure pin mismatch")
    record=json.loads(raw)
    if registry._canonical(record)!=raw:
        raise ValueError("noncanonical closure")
    return record


def finalize_bilateral_sender(path,head,count,config,roster,roster_pin,endpoints,policy_pin,
        authority,authority_pin,receiver_anchors,proofs):
    """Close the final sender batch, retain its history and fence the enrolled sender."""
    conn=None
    try:
        config,roster,endpoints,authority,receiver_anchors,proofs=copy.deepcopy(
            (config,roster,endpoints,authority,receiver_anchors,proofs))
        replica.handoff._separate(path,config["publication_inputs"])
        if not Path(path).is_file():
            raise ValueError("existing sender required")
        conn=distribution._open(path,True)
        pending,used,_=distribution._scan(conn,head,count,config,roster,roster_pin,endpoints,policy_pin)
        record={"schema_version":"8.1.0","source_head":head,"source_count":count,
                "authority_pin":authority_pin,"proofs":proofs}
        raw=registry._canonical(record)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("closure capacity")
        pin,kind,receipts=_verify(conn,record,config,roster,roster_pin,endpoints,policy_pin,
                                  authority,authority_pin,receiver_anchors,used)
        terminal,terminal_count=head,count
        if kind=="pending":
            if pending is None or pending[0]!=pin:
                raise ValueError("pending mismatch")
            terminal=distribution._append(conn,head,count,{"kind":"complete","reservation_sha256":pin,"receipts":receipts})
            terminal_count=count+1
        # A previously failed/abandoned batch remains historically failed/abandoned.
        # The separate closure records its later reconciliation, never rewrites it.
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn.execute(TABLE)
        conn.execute("INSERT INTO bilateral_finalization VALUES (1,?,?)",(raw,digest))
        for name in FENCES:
            conn.execute(_sql(name))
        _read(conn,digest)
        distribution._scan(conn,terminal,terminal_count,config,roster,roster_pin,endpoints,policy_pin)
        conn.execute("COMMIT")
        return _deny("bilateral sender finalized hold",bilateral_finalization_valid=True,
                     bilateral_finalization_recorded=True,sender_writer_fenced=True,
                     remote_enforcement_claims_valid=True,original_sender_status=kind,
                     finalization_sha256=digest,sender_head_sha256=terminal,
                     sender_event_count=terminal_count,handoff_quarantine_active=True,
                     temporal_quarantine_active=True)
    except ERRORS:
        return _deny("bilateral sender finalization unconfirmed; audit sender")
    finally:
        if conn is not None:
            conn.close()


def audit_bilateral_sender(path,head,count,expected_finalization_pin,config,roster,roster_pin,
        endpoints,policy_pin,authority,authority_pin,receiver_anchors):
    conn=None
    try:
        config,roster,endpoints,authority,receiver_anchors=copy.deepcopy(
            (config,roster,endpoints,authority,receiver_anchors))
        replica.handoff._separate(path,config["publication_inputs"])
        conn=distribution._open(path,False)
        pending,used,_=distribution._scan(conn,head,count,config,roster,roster_pin,endpoints,policy_pin)
        if pending is not None:
            raise ValueError("sender still pending")
        record=_read(conn,expected_finalization_pin)
        pin,kind,receipts=_verify(conn,record,config,roster,roster_pin,endpoints,policy_pin,
                                  authority,authority_pin,receiver_anchors,used)
        if kind=="pending":
            if count!=record["source_count"]+1:
                raise ValueError("post-finalization count mismatch")
            _,_,actual_pin,_,status,actual_receipts=_source(conn,head,count)
            if actual_pin!=pin or status!="complete" or actual_receipts!=receipts:
                raise ValueError("sender completion mismatch")
        elif head!=record["source_head"] or count!=record["source_count"]:
            raise ValueError("closed source mismatch")
        return _deny("bilateral sender closure audited hold",bilateral_finalization_valid=True,
                     sender_writer_fenced=True,remote_enforcement_claims_valid=True,
                     original_sender_status=kind,finalization_sha256=expected_finalization_pin,
                     sender_head_sha256=head,sender_event_count=count,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("bilateral sender audit denied")
    finally:
        if conn is not None:
            conn.close()
