#!/usr/bin/env python3
"""v7.7 pinned quarantine distribution and durable signed receipt journal."""
import copy
import hashlib
import http.client
import importlib.util
import json
import secrets
import sqlite3
from pathlib import Path


def _load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


replica=_load("quarantine_replica_v76","rfc3161_quarantine_replication.py")
transport=_load("transport_v56","rfc3161_authenticated_replica_recovery_extension.py")
remote,registry=replica.remote,replica.registry
ERRORS=replica.ERRORS+(http.client.HTTPException,)
DOMAIN=b"PALACO-QUARANTINE-DISTRIBUTION-LEDGER-V7.7\x00"
POLICY_DOMAIN=b"PALACO-QUARANTINE-DISTRIBUTION-POLICY-V7.7\x00"
RECEIPT_DOMAIN=b"PALACO-QUARANTINE-DISTRIBUTION-RECEIPT-V7.7\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES,MAX_RESPONSE=16,13*1024*1024,8192
SCHEMA="""CREATE TABLE IF NOT EXISTS quarantine_distribution(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS quarantine_distribution_no_update BEFORE UPDATE ON quarantine_distribution
    BEGIN SELECT RAISE(ABORT, 'immutable distribution evidence'); END;
    CREATE TRIGGER IF NOT EXISTS quarantine_distribution_no_delete BEFORE DELETE ON quarantine_distribution
    BEGIN SELECT RAISE(ABORT, 'immutable distribution evidence'); END;"""


def _deny(reason,**fields):
    return {**replica._deny(reason),"distribution_journal_valid":False,
            "authenticated_distribution_receipts_recorded":False,
            "historical_distribution_receipts_valid":False,**fields}


def _policy(config,roster,roster_pin,endpoints):
    return {"seal_sha256":config["expected_seal_pin"],"conflict_sha256":config["expected_conflict_pin"],
            "replica_roster":roster,"replica_roster_sha256":roster_pin,"endpoints":endpoints}


def _check_policy(config,roster,roster_pin,endpoints,pin):
    if (not remote._hex(pin) or remote._digest(POLICY_DOMAIN,
            _policy(config,roster,roster_pin,endpoints))!=pin
            or type(endpoints) is not dict or not 2<=len(endpoints)<=8
            or set(endpoints)!=set(roster["keys"])):
        raise ValueError("unapproved distribution policy")
    values=[transport._endpoint(x) for x in endpoints.values()]
    if any(len({v[i] for v in values})!=len(values) for i in range(3)):
        raise ValueError("shared endpoint identity")


def _send(endpoint,nonce,raw):
    host,ip,pin=transport._endpoint(endpoint)
    if not remote._hex(nonce) or type(raw) is not bytes or not 1<=len(raw)<=replica.freeze.MAX_SEAL:
        raise ValueError("invalid outbound package")
    conn=transport._PinnedHTTPS(host,ip,pin)
    try:
        # PKIX hostname and SPKI authentication precede the request body.
        conn.request("POST","/v7.7/quarantine-package?challenge="+nonce,body=raw,
            headers={"Content-Type":"application/json","Accept":"application/json",
                     "Connection":"close","Cache-Control":"no-store"})
        response=conn.getresponse()
        lengths=response.headers.get_all("Content-Length")
        if (response.status!=200 or response.headers.get_all("Content-Type")!=["application/json"]
                or response.headers.get_all("Content-Encoding") not in (None,["identity"])
                or response.headers.get_all("Transfer-Encoding") is not None
                or lengths is None or len(lengths)!=1 or not lengths[0].isascii()
                or not lengths[0].isdecimal() or len(lengths[0])>5
                or not 1<=int(lengths[0])<=MAX_RESPONSE):
            raise ValueError("unapproved distribution response")
        body=response.read(int(lengths[0]))
        if len(body)!=int(lengths[0]):
            raise ValueError("truncated receipt")
        return body
    finally:
        conn.close()


def _claim(sid,event,config,pin):
    return {"schema_version":"7.7.0","replica_id":sid,"policy_sha256":pin,
            "request_nonce_sha256":event["nonces"][sid],"replica_challenge_sha256":event["nonce"],
            "package_sha256":hashlib.sha256(bytes.fromhex(event["package"])).hexdigest(),
            "seal_sha256":config["expected_seal_pin"],"conflict_sha256":config["expected_conflict_pin"],
            "quarantine_required":True}


def _receipt(sid,event,config,pin,roster,sig):
    if type(sig) is not str or not registry.HEX128.fullmatch(sig):
        raise ValueError("invalid receipt signature")
    remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(roster["keys"][sid])).verify(
        bytes.fromhex(sig),RECEIPT_DOMAIN+registry._canonical(_claim(sid,event,config,pin)))


def _response(sid,event,config,pin,roster,body):
    if type(body) is not bytes or not 1<=len(body)<=MAX_RESPONSE:
        raise ValueError("invalid response size")
    response=json.loads(body.decode("utf-8"))
    if (type(response) is not dict or set(response)!={"claim","signature"}
            or registry._canonical(response)!=body
            or registry._canonical(response["claim"])!=registry._canonical(_claim(sid,event,config,pin))):
        raise ValueError("receipt binding mismatch")
    _receipt(sid,event,config,pin,roster,response["signature"])
    return response["signature"]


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


def _reserve(event,config,roster,roster_pin,endpoints,pin,used):
    if (type(event) is not dict or set(event)!={"kind","package","nonce","signatures","nonces","policy_pin"}
            or event["kind"]!="reserve" or event["policy_pin"]!=pin
            or type(event["package"]) is not str or len(event["package"])>2*replica.freeze.MAX_SEAL):
        raise ValueError("invalid reservation")
    raw=bytes.fromhex(event["package"])
    if raw.hex()!=event["package"]:
        raise ValueError("noncanonical package")
    replica._verify(raw,config,roster,roster_pin,event["nonce"],event["signatures"])
    upstream=replica._decode(raw,config)[-1]
    nonces=event["nonces"]
    if type(nonces) is not dict or set(nonces)!=set(endpoints):
        raise ValueError("incomplete request nonce roster")
    fresh=set(nonces.values())|{event["nonce"]}
    if (len(fresh)!=len(nonces)+1 or not all(remote._hex(x) for x in fresh)
            or fresh.intersection(used|upstream)):
        raise ValueError("distribution nonce replay")
    used.update(fresh)


def _scan(conn,head,count,config,roster,roster_pin,endpoints,pin):
    _check_policy(config,roster,roster_pin,endpoints,pin)
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid external journal anchor")
    previous,actual,pending,completed=GENESIS,0,None,0
    used=set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=13631488 "
            "THEN raw ELSE NULL END,digest FROM quarantine_distribution ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=size<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("distribution chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if type(event) is not dict or registry._canonical(event)!=raw:
            raise ValueError("noncanonical journal event")
        if event.get("kind")=="reserve":
            if pending is not None:
                raise ValueError("unclosed reservation")
            _reserve(event,config,roster,roster_pin,endpoints,pin,used)
            pending=(digest,event)
        elif event.get("kind") in ("complete","failed","abandon"):
            if (pending is None or set(event)!={"kind","reservation_sha256","receipts"}
                    or event["reservation_sha256"]!=pending[0]):
                raise ValueError("unbound completion")
            receipts=event["receipts"]
            if type(receipts) is not dict or not set(receipts).issubset(endpoints):
                raise ValueError("invalid receipt roster")
            for sid,sig in receipts.items():
                _receipt(sid,pending[1],config,pin,roster,sig)
            if event["kind"]=="complete":
                if set(receipts)!=set(endpoints):
                    raise ValueError("incomplete receipt quorum")
                completed+=1
            elif event["kind"]=="abandon" and receipts:
                raise ValueError("unexpected abandonment receipts")
            elif event["kind"]=="failed" and set(receipts)==set(endpoints):
                raise ValueError("failed batch contains full quorum")
            pending=None
        else:
            raise ValueError("unknown event")
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("external distribution terminal mismatch")
    return pending,used,completed


def _append(conn,head,count,event):
    raw=registry._canonical(event)
    if count>=MAX_EVENTS or not 1<=len(raw)<=MAX_BYTES:
        raise ValueError("journal capacity")
    digest=_hash(head,count+1,raw)
    conn.execute("INSERT INTO quarantine_distribution VALUES (?,?,?,?)",(count+1,head,raw,digest))
    return digest


def _finish(path,head,count,config,roster,roster_pin,endpoints,pin,kind,receipts):
    conn=None
    try:
        replica.handoff._separate(path,config["publication_inputs"])
        conn=_open(path,True)
        pending,_,_=_scan(conn,head,count,config,roster,roster_pin,endpoints,pin)
        if pending is None or pending[0]!=head:
            raise ValueError("missing reservation")
        if kind not in ("complete","failed","abandon") or type(receipts) is not dict:
            raise ValueError("invalid completion")
        if not set(receipts).issubset(endpoints):
            raise ValueError("invalid receipt roster")
        for sid,sig in receipts.items():
            _receipt(sid,pending[1],config,pin,roster,sig)
        if ((kind=="complete")!=(set(receipts)==set(endpoints))
                or (kind=="abandon" and receipts)):
            raise ValueError("invalid completion quorum")
        terminal=_append(conn,head,count,{"kind":kind,"reservation_sha256":head,"receipts":receipts})
        conn.execute("COMMIT")
        return _deny("distribution "+kind+" recorded hold",distribution_journal_valid=True,
                     authenticated_distribution_receipts_recorded=kind=="complete",
                     partial_receipt_count=len(receipts) if kind=="failed" else 0,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     journal_head_sha256=terminal,journal_event_count=count+1)
    except ERRORS:
        return _deny("distribution completion unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def distribute_quarantine_package(path,head,count,raw,config,roster,roster_pin,nonce,signatures,
                                  endpoints,policy_pin):
    """Explicit outbound operation. Commit all challenges before any network I/O."""
    conn=None
    try:
        raw,config,roster,signatures,endpoints=copy.deepcopy((raw,config,roster,signatures,endpoints))
        replica.handoff._separate(path,config["publication_inputs"])
        _check_policy(config,roster,roster_pin,endpoints,policy_pin)
        replica._verify(raw,config,roster,roster_pin,nonce,signatures)
        event={"kind":"reserve","package":raw.hex(),"nonce":nonce,"signatures":signatures,
               "nonces":{sid:secrets.token_hex(32) for sid in sorted(endpoints)},"policy_pin":policy_pin}
        conn=_open(path,True)
        pending,used,_=_scan(conn,head,count,config,roster,roster_pin,endpoints,policy_pin)
        if pending is not None or count>MAX_EVENTS-2:
            raise ValueError("pending reservation or capacity")
        _reserve(event,config,roster,roster_pin,endpoints,policy_pin,used)
        reservation=_append(conn,head,count,event)
        conn.execute("COMMIT")
    except ERRORS:
        return _deny("distribution reservation denied")
    finally:
        if conn is not None:
            conn.close()
    receipts={}
    try:
        for sid in sorted(endpoints):
            body=_send(endpoints[sid],event["nonces"][sid],raw)
            receipts[sid]=_response(sid,event,config,policy_pin,roster,body)
        kind="complete"
    except ERRORS:
        kind="failed"
    out=_finish(path,reservation,count+1,config,roster,roster_pin,endpoints,policy_pin,kind,receipts)
    if not out["distribution_journal_valid"]:
        return _deny("completion uncertain; reconcile reservation",
                     reservation_sha256=reservation,reservation_event_count=count+1)
    return out


def abandon_quarantine_distribution(path,head,count,config,roster,roster_pin,endpoints,policy_pin):
    return _finish(path,head,count,*copy.deepcopy((config,roster,roster_pin,endpoints,policy_pin)),
                   "abandon",{})


def audit_quarantine_distribution(path,head,count,config,roster,roster_pin,endpoints,policy_pin):
    conn=None
    try:
        config,roster,endpoints=copy.deepcopy((config,roster,endpoints))
        replica.handoff._separate(path,config["publication_inputs"])
        conn=_open(path,False)
        pending,used,completed=_scan(conn,head,count,config,roster,roster_pin,endpoints,policy_pin)
        return _deny("distribution evidence audited hold",distribution_journal_valid=True,
                     historical_distribution_receipts_valid=completed>0,completed_batch_count=completed,
                     consumed_challenge_count=len(used),pending_reservation_sha256=pending[0] if pending else None,
                     handoff_quarantine_active=count>0,temporal_quarantine_active=count>0,
                     journal_head_sha256=head,journal_event_count=count)
    except ERRORS:
        return _deny("distribution journal audit denied")
    finally:
        if conn is not None:
            conn.close()
