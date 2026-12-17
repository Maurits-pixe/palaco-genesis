#!/usr/bin/env python3
"""v6.8 authenticated temporal retrieval and crash-safe recovery evidence."""
import base64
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


replica=_load("temporal_replica_v67","rfc3161_temporal_evidence_replication.py")
transport=_load("remote_replica_v56","rfc3161_authenticated_replica_recovery_extension.py")
remote,registry,evidence=replica.remote,replica.registry,replica.evidence
DOMAIN=b"PALACO-TEMPORAL-RETRIEVAL-JOURNAL-V6.8\x00"
POLICY_DOMAIN=b"PALACO-TEMPORAL-RETRIEVAL-POLICY-V6.8\x00"
RESPONSE_DOMAIN=b"PALACO-TEMPORAL-RETRIEVAL-RESPONSE-V6.8\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS=16
MAX_EVENT=66*1024*1024
MAX_RESPONSE=((replica.MAX_SNAPSHOT+2)//3)*4+8192
CONFIG_FIELDS=("genesis_policy_pin","genesis_trust_pin","time_roster","time_roster_pin",
               "tsa_policy","expected_tsa_policy_pin","replica_roster","replica_roster_pin")
ERRORS=evidence.ERRORS+(http.client.HTTPException,)
SCHEMA="""CREATE TABLE IF NOT EXISTS temporal_retrieval(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS temporal_retrieval_no_update BEFORE UPDATE ON temporal_retrieval
    BEGIN SELECT RAISE(ABORT, 'immutable temporal retrieval'); END;
    CREATE TRIGGER IF NOT EXISTS temporal_retrieval_no_delete BEFORE DELETE ON temporal_retrieval
    BEGIN SELECT RAISE(ABORT, 'immutable temporal retrieval'); END;"""


def _deny(reason,**fields):
    return {**replica._deny(reason),"temporal_retrieval_journal_valid":False,
            "authenticated_temporal_retrieval_recorded":False,
            "historical_remote_receipts_valid":False,**fields}


def _policy(args,endpoints):
    return {"config":{k:args[k] for k in CONFIG_FIELDS},"endpoints":endpoints}


def _check_policy(policy,pin):
    if (type(policy) is not dict or set(policy)!={"config","endpoints"}
            or type(policy["config"]) is not dict or set(policy["config"])!=set(CONFIG_FIELDS)
            or not remote._hex(pin) or remote._digest(POLICY_DOMAIN,policy)!=pin):
        raise ValueError("unapproved retrieval policy")
    endpoints=policy["endpoints"]
    if (type(endpoints) is not dict or not 2<=len(endpoints)<=8
            or set(endpoints)!=set(policy["config"]["replica_roster"]["keys"])):
        raise ValueError("invalid endpoint roster")
    values=[transport._endpoint(x) for x in endpoints.values()]
    if any(len({v[i] for v in values})!=len(values) for i in range(3)):
        raise ValueError("shared endpoint identity")


def _retrieve(endpoint,nonce):
    host,ip,pin=transport._endpoint(endpoint)
    if not remote._hex(nonce):
        raise ValueError("invalid request nonce")
    conn=transport._PinnedHTTPS(host,ip,pin)
    try:
        conn.request("GET","/v6.8/temporal-snapshot.json?challenge="+nonce,
                     headers={"Accept":"application/json","Connection":"close","Cache-Control":"no-store"})
        response=conn.getresponse()
        if (response.status!=200 or response.headers.get_all("Content-Type")!=["application/json"]
                or response.headers.get_all("Content-Encoding") not in (None,["identity"])
                or response.headers.get_all("Transfer-Encoding") is not None):
            raise ValueError("invalid response headers")
        lengths=response.headers.get_all("Content-Length")
        if (lengths is None or len(lengths)!=1 or not lengths[0].isascii()
                or not lengths[0].isdecimal() or len(lengths[0])>9
                or not 1<=int(lengths[0])<=MAX_RESPONSE):
            raise ValueError("response exceeds bound")
        raw=response.read(int(lengths[0]))
        if len(raw)!=int(lengths[0]):
            raise ValueError("truncated response")
        return raw
    finally:
        conn.close()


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


def _encoded(args):
    out=copy.deepcopy(args)
    out["raw"]=args["raw"].hex()
    return out


def _decoded(args):
    out=copy.deepcopy(args)
    raw=out["raw"]
    if type(raw) is not str or len(raw)>2*replica.MAX_SNAPSHOT:
        raise ValueError("invalid snapshot encoding")
    out["raw"]=bytes.fromhex(raw)
    if out["raw"].hex()!=raw:
        raise ValueError("noncanonical snapshot encoding")
    return out


def _claim(rid,reservation):
    args=reservation["inputs"]
    return {"schema_version":"6.8.0","replica_id":rid,"policy_sha256":reservation["policy_pin"],
            "request_nonce_sha256":reservation["nonces"][rid],
            "custody_challenge_sha256":args["challenge"],
            "snapshot_sha256":args["expected_snapshot_sha256"],"evidence_head_sha256":args["head"],
            "evidence_event_count":args["count"],"temporal_quarantine_active":reservation["quarantine"]}


def _verify_receipt(rid,reservation,signature):
    if type(signature) is not str or not registry.HEX128.fullmatch(signature):
        raise ValueError("invalid replica signature")
    key=reservation["inputs"]["replica_roster"]["keys"][rid]
    remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        bytes.fromhex(signature),RESPONSE_DOMAIN+registry._canonical(_claim(rid,reservation)))


def _response(rid,reservation,raw,snapshot):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_RESPONSE:
        raise ValueError("unbounded remote response")
    value=json.loads(raw.decode("utf-8"))
    if (type(value) is not dict or set(value)!={"claim","signature_hex","snapshot_base64"}
            or registry._canonical(value)!=raw
            or registry._canonical(value["claim"])!=registry._canonical(_claim(rid,reservation))
            or type(value["snapshot_base64"]) is not str):
        raise ValueError("remote response binding mismatch")
    _verify_receipt(rid,reservation,value["signature_hex"])
    body=base64.b64decode(value["snapshot_base64"],validate=True)
    if body!=snapshot or base64.b64encode(body).decode("ascii")!=value["snapshot_base64"]:
        raise ValueError("remote snapshot differs")
    return value["signature_hex"]


def _reserve_check(event,policy,pin,used,prior):
    if set(event)!={"kind","inputs","policy_pin","nonces","quarantine"} or event["policy_pin"]!=pin:
        raise ValueError("invalid reservation")
    args=_decoded(event["inputs"])
    if _policy(args,policy["endpoints"])!=policy:
        raise ValueError("historical policy substitution")
    state=replica._verify(**args)
    if type(event["quarantine"]) is not bool or event["quarantine"]!=(state["divergence"] is not None):
        raise ValueError("quarantine mismatch")
    nonces=event["nonces"]
    if type(nonces) is not dict or set(nonces)!=set(policy["endpoints"]):
        raise ValueError("invalid request nonce roster")
    values=set(nonces.values())|{args["challenge"]}
    if (len(values)!=len(nonces)+1 or not all(remote._hex(x) for x in values)
            or values.intersection(used|state["nonces"]) or state["nonces"].intersection(used)):
        raise ValueError("challenge replay")
    if prior is not None:
        if (len(state["heads"])<len(prior["heads"])
                or state["heads"][:len(prior["heads"])]!=prior["heads"]
                or (prior["divergence"] is not None and state["divergence"]!=prior["divergence"])):
            raise ValueError("recovery rollback or fork")
    used.update(values)
    return state


def _scan(conn,head,count,policy,pin):
    _check_policy(policy,pin)
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid external journal anchor")
    previous,actual,pending,prior,completed=GENESIS,0,None,None,0
    used=set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=69206016 "
            "THEN raw ELSE NULL END,digest FROM temporal_retrieval ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=size<=MAX_EVENT or _hash(previous,seq,raw)!=digest):
            raise ValueError("journal integrity mismatch")
        event=json.loads(raw.decode("utf-8"))
        if type(event) is not dict or registry._canonical(event)!=raw:
            raise ValueError("noncanonical journal event")
        if event.get("kind")=="reserve":
            if pending is not None:
                raise ValueError("unclosed reservation")
            prior=_reserve_check(event,policy,pin,used,prior)
            pending=(digest,event)
        elif event.get("kind") in ("complete","failed","abandon"):
            if (pending is None or set(event)!={"kind","reservation_sha256","signatures"}
                    or event["reservation_sha256"]!=pending[0]):
                raise ValueError("unbound completion")
            sigs=event["signatures"]
            if event["kind"]=="complete":
                if type(sigs) is not dict or set(sigs)!=set(policy["endpoints"]):
                    raise ValueError("incomplete retrieval quorum")
                for sid,sig in sigs.items():
                    _verify_receipt(sid,pending[1],sig)
                completed+=1
            elif sigs!={}:
                raise ValueError("invalid failed receipt")
            pending=None
        else:
            raise ValueError("unknown journal event")
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("independent terminal anchor mismatch")
    return pending,used,prior,completed


def _append(conn,head,count,event):
    raw=registry._canonical(event)
    if count>=MAX_EVENTS or not 1<=len(raw)<=MAX_EVENT:
        raise ValueError("journal capacity exceeded")
    digest=_hash(head,count+1,raw)
    conn.execute("INSERT INTO temporal_retrieval VALUES (?,?,?,?)",(count+1,head,raw,digest))
    return digest


def _finish(path,head,count,policy,pin,kind,sigs):
    conn=None
    try:
        conn=_open(path,True)
        pending,_,prior,_=_scan(conn,head,count,policy,pin)
        if pending is None or pending[0]!=head:
            raise ValueError("missing reservation")
        if kind=="complete":
            if type(sigs) is not dict or set(sigs)!=set(policy["endpoints"]):
                raise ValueError("missing receipt quorum")
            for sid,sig in sigs.items():
                _verify_receipt(sid,pending[1],sig)
        elif kind not in ("failed","abandon") or sigs!={}:
            raise ValueError("invalid completion")
        terminal=_append(conn,head,count,{"kind":kind,"reservation_sha256":head,"signatures":sigs})
        conn.execute("COMMIT")
        return _deny("retrieval "+kind+" recorded hold",temporal_retrieval_journal_valid=True,
                     authenticated_temporal_retrieval_recorded=kind=="complete",
                     temporal_quarantine_active=prior["divergence"] is not None,
                     journal_head_sha256=terminal,journal_event_count=count+1)
    except ERRORS:
        return _deny("retrieval completion denied")
    finally:
        if conn is not None:
            conn.close()


def retrieve_and_record_temporal_replicas(path,head,count,replica_inputs,endpoints,policy_pin):
    """Reserve durable nonces before GET. A crash leaves a pending reservation."""
    conn=None
    try:
        args,endpoints=copy.deepcopy((replica_inputs,endpoints))
        policy=_policy(args,endpoints)
        _check_policy(policy,policy_pin)
        state=replica._verify(**args)
        event={"kind":"reserve","inputs":_encoded(args),"policy_pin":policy_pin,
               "nonces":{sid:secrets.token_hex(32) for sid in sorted(endpoints)},
               "quarantine":state["divergence"] is not None}
        conn=_open(path,True)
        pending,used,prior,_=_scan(conn,head,count,policy,policy_pin)
        if pending is not None or count>MAX_EVENTS-2:
            raise ValueError("outstanding reservation or capacity")
        _reserve_check(event,policy,policy_pin,used,prior)
        reservation=_append(conn,head,count,event)
        conn.execute("COMMIT")
    except ERRORS:
        return _deny("temporal retrieval reservation denied")
    finally:
        if conn is not None:
            conn.close()
    sigs={}
    try:
        for sid in sorted(endpoints):
            raw=_retrieve(endpoints[sid],event["nonces"][sid])
            sigs[sid]=_response(sid,event,raw,args["raw"])
        kind="complete"
    except ERRORS:
        kind,sigs="failed",{}
    out=_finish(path,reservation,count+1,policy,policy_pin,kind,sigs)
    if not out["temporal_retrieval_journal_valid"]:
        return _deny("completion unconfirmed; reconcile reservation",
                     reservation_sha256=reservation,reservation_event_count=count+1)
    return out


def abandon_temporal_retrieval(path,head,count,policy,policy_pin):
    return _finish(path,head,count,copy.deepcopy(policy),policy_pin,"abandon",{})


def audit_temporal_retrieval_journal(path,head,count,policy,policy_pin):
    conn=None
    try:
        conn=_open(path,False)
        pending,used,prior,completed=_scan(conn,head,count,copy.deepcopy(policy),policy_pin)
        return _deny("historical receipt claims audited hold",temporal_retrieval_journal_valid=True,
                     historical_remote_receipts_valid=completed>0,completed_batch_count=completed,
                     consumed_challenge_count=len(used),pending_reservation_sha256=pending[0] if pending else None,
                     temporal_quarantine_active=prior is not None and prior["divergence"] is not None,
                     journal_head_sha256=head,journal_event_count=count)
    except ERRORS:
        return _deny("temporal retrieval audit denied")
    finally:
        if conn is not None:
            conn.close()
