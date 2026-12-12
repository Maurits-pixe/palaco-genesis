#!/usr/bin/env python3
"""v6.6 durable dual TSA evidence, self-contained replay and fork quarantine."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("temporal_anchor_v65",
    Path(__file__).with_name("rfc3161_constitutional_temporal_anchoring.py"))
anchor=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(anchor)
ledger,remote,registry,evidence=anchor.ledger,anchor.remote,anchor.registry,anchor.evidence
DOMAIN=b"PALACO-DUAL-TSA-EVIDENCE-LEDGER-V6.6\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS=16
MAX_SOURCE_BYTES=4*1024*1024
MAX_BYTES=12*1024*1024
BINARY_GATE_FIELDS=("raw_response","trusted_signer_ski","tsa_certificate_der",
                    "trust_root_der","signed_crl_der")
SCHEMA="""CREATE TABLE IF NOT EXISTS dual_tsa_evidence(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS dual_tsa_no_update BEFORE UPDATE ON dual_tsa_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable TSA evidence'); END;
    CREATE TRIGGER IF NOT EXISTS dual_tsa_no_delete BEFORE DELETE ON dual_tsa_evidence
    BEGIN SELECT RAISE(ABORT, 'immutable TSA evidence'); END;"""


def _deny(reason,**fields):
    return {**anchor._deny(reason),"dual_tsa_evidence_ledger_valid":False,
            "dual_tsa_evidence_recorded":False,"temporal_split_view_detected":False,
            "temporal_quarantine_active":False,**fields}


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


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


def _encode(items):
    items=copy.deepcopy(items)
    for item in items.values():
        for key in BINARY_GATE_FIELDS:
            raw=item["gate"][key]
            if type(raw) is not bytes:
                raise ValueError("invalid DER or SKI")
            item["gate"][key]=raw.hex()
        if type(item["ocsp_der"]) is not bytes:
            raise ValueError("invalid OCSP")
        item["ocsp_der"]=item["ocsp_der"].hex()
    return items


def _unhex(value):
    if type(value) is not str or len(value)>MAX_BYTES:
        raise ValueError("invalid binary evidence")
    raw=bytes.fromhex(value)
    if raw.hex()!=value:
        raise ValueError("noncanonical binary evidence")
    return raw


def _decode(items):
    items=copy.deepcopy(items)
    for item in items.values():
        for key in BINARY_GATE_FIELDS:
            item["gate"][key]=_unhex(item["gate"][key])
        item["ocsp_der"]=_unhex(item["ocsp_der"])
    return items


def _capture(path,head,count,config):
    conn=ledger._open(path,False)
    try:
        # Capture and validate in the same read snapshot.
        ledger._scan(conn,head,count,*config[:4])
        rows,total=[],0
        for seq,prev,size,raw,digest in conn.execute(
                "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=2097152 "
                "THEN raw ELSE NULL END,digest FROM succession_evidence ORDER BY seq"):
            total+=size
            if len(rows)>=ledger.MAX_EVENTS or total>MAX_SOURCE_BYTES or type(raw) is not bytes:
                raise ValueError("source snapshot capacity exceeded")
            rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
        return rows
    finally:
        conn.close()


def _replay(rows,head,count,config):
    gp,gt,tr,tp=config[:4]
    if (type(rows) is not list or type(count) is not int or not 1<=count<=ledger.MAX_EVENTS
            or len(rows)!=count or not remote._hex(head)
            or not all(remote._hex(x) for x in (gp,gt,tp))
            or remote._digest(ledger.ROSTER_DOMAIN,tr)!=tp):
        raise ValueError("invalid source snapshot anchors")
    previous,current,used,last_time,total=ledger.GENESIS,None,set(),0,0
    heads=[previous]
    for seq,row in enumerate(rows,1):
        if type(row) is not dict or set(row)!={"seq","previous","raw","digest"}:
            raise ValueError("invalid source event")
        raw=_unhex(row["raw"])
        total+=len(raw)
        if (type(row["seq"]) is not int or row["seq"]!=seq or row["previous"]!=previous
                or not 1<=len(raw)<=ledger.MAX_BYTES or total>MAX_SOURCE_BYTES
                or ledger._hash(previous,seq,raw)!=row["digest"]):
            raise ValueError("source chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical source event")
        current,last_time=ledger._apply(event,previous,seq-1,current,used,last_time,gp,gt,tr,tp)
        previous=row["digest"]
        heads.append(previous)
    if previous!=head:
        raise ValueError("source terminal mismatch")
    return current,used,last_time,tuple(heads)


def _classify(event,config,prior,nonces,source_nonces,frozen):
    if frozen or type(event) is not dict or set(event)!={"head","count","rows","start","end","challenge","tsa"}:
        raise ValueError("frozen or invalid evidence event")
    h,used,last_time,heads=_replay(event["rows"],event["head"],event["count"],config)
    nonce=event["challenge"]
    if nonce in nonces or nonce in source_nonces or used.intersection(nonces):
        raise ValueError("cross-event challenge replay")
    checked=anchor._verify_snapshot(h,used,last_time,event["head"],event["count"],
        *config,event["start"],event["end"],nonce,_decode(event["tsa"]))
    if not checked["dual_tsa_anchor_review_valid"]:
        raise ValueError("invalid dual TSA proof")
    divergence=None
    for old in prior:
        for index in range(1,min(len(old),len(heads))):
            if old[index]!=heads[index]:
                divergence=index if divergence is None else min(index,divergence)
                break
    if divergence is None and prior and len(heads)<max(map(len,prior)):
        raise ValueError("stale source prefix")
    nonces.add(nonce)
    source_nonces.update(used)
    prior.append(heads)
    return divergence


def _scan(conn,head,count,config):
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS):
        raise ValueError("invalid external evidence anchor")
    anchor._validate_policy(config[4],config[5])
    previous,actual,divergence=GENESIS,0,None
    prior,nonces,source_nonces=[],set(),set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=12582912 "
            "THEN raw ELSE NULL END,digest FROM dual_tsa_evidence ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous
                or type(raw) is not bytes or not 1<=size<=MAX_BYTES
                or _hash(previous,seq,raw)!=digest):
            raise ValueError("evidence chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical evidence")
        divergence=_classify(event,config,prior,nonces,source_nonces,divergence is not None)
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("external evidence head mismatch")
    return prior,nonces,source_nonces,divergence


def record_dual_tsa_evidence(path,evidence_head,evidence_count,anchor_inputs):
    """Append original DER and verified snapshot; first divergent view freezes this journal."""
    conn=None
    try:
        args=copy.deepcopy(anchor_inputs)
        evidence._separate(path,args["path"])
        config=tuple(args[k] for k in ("genesis_policy_pin","genesis_trust_pin","time_roster",
                     "time_roster_pin","tsa_policy","expected_tsa_policy_pin"))
        rows=_capture(args["path"],args["head"],args["count"],config)
        event={"head":args["head"],"count":args["count"],"rows":rows,
               "start":args["start_unix"],"end":args["end_unix"],"challenge":args["challenge"],
               "tsa":_encode(args["tsa_evidence"])}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES or evidence_count>=MAX_EVENTS:
            return _deny("dual TSA evidence capacity exceeded")
        conn=_open(path,True)
        prior,nonces,source_nonces,divergence=_scan(conn,evidence_head,evidence_count,config)
        if divergence is not None:
            return _deny("temporal quarantine blocks append",temporal_quarantine_active=True)
        divergence=_classify(event,config,prior,nonces,source_nonces,False)
        terminal=_hash(evidence_head,evidence_count+1,raw)
        conn.execute("INSERT INTO dual_tsa_evidence VALUES (?,?,?,?)",
                     (evidence_count+1,evidence_head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("dual TSA evidence recorded hold",dual_tsa_evidence_ledger_valid=True,
                     dual_tsa_evidence_recorded=True,temporal_split_view_detected=divergence is not None,
                     temporal_quarantine_active=divergence is not None,divergence_event_index=divergence,
                     evidence_head_sha256=terminal,evidence_event_count=evidence_count+1)
    except evidence.ERRORS:
        return _deny("dual TSA evidence append denied")
    finally:
        if conn is not None:
            conn.close()


def audit_dual_tsa_evidence(path,head,count,genesis_policy_pin,genesis_trust_pin,
                            time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin):
    """Replay stored source events and original DER without source database or network."""
    conn=None
    try:
        config=copy.deepcopy((genesis_policy_pin,genesis_trust_pin,time_roster,time_roster_pin,
                              tsa_policy,expected_tsa_policy_pin))
        conn=_open(path,False)
        prior,nonces,_,divergence=_scan(conn,head,count,config)
        return _deny("dual TSA evidence audited hold",dual_tsa_evidence_ledger_valid=True,
                     evidence_head_sha256=head,evidence_event_count=count,
                     consumed_challenge_count=len(nonces),temporal_split_view_detected=divergence is not None,
                     temporal_quarantine_active=divergence is not None,divergence_event_index=divergence)
    except evidence.ERRORS:
        return _deny("dual TSA evidence audit denied")
    finally:
        if conn is not None:
            conn.close()
