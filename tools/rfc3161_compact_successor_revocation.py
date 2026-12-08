#!/usr/bin/env python3
"""v8.6 compact signed revocation evidence with mandatory source replay."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("continuity_v85",
    Path(__file__).with_name("rfc3161_successor_checkpoint_continuity.py"))
continuity=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(continuity)
remote,registry,evidence=continuity.remote,continuity.registry,continuity.evidence
ERRORS=continuity.ERRORS
DOMAIN=b"PALACO-SUCCESSOR-REVOCATION-LEDGER-V8.6\x00"
ROSTER_DOMAIN=b"PALACO-SUCCESSOR-REVOCATION-WITNESSES-V8.6\x00"
CLAIM_DOMAIN=b"PALACO-SUCCESSOR-REVOCATION-CLAIM-V8.6\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=4,32768
FIELDS=("path","head","count","origin","registrars","registrar_pin","witnesses",
        "witness_pin","propagators","propagation_pin")
TABLE="CREATE TABLE successor_revocations(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 4), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER revocation_no_"+op.lower()+" BEFORE "+op+
        " ON successor_revocations BEGIN SELECT RAISE(ABORT, 'immutable revocation evidence'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**continuity._deny(reason),"revocation_registry_valid":False,
            "compact_revocation_recorded":False,"revocation_claim_prepared":False,
            "operational_revocation_enforced":False,"external_revocation_proven":False,**fields}


def _source(source):
    if (type(source) is not dict or set(source)!=set(FIELDS)
            or not remote._hex(source["head"]) or type(source["count"]) is not int
            or not 1<=source["count"]<=continuity.MAX_EVENTS):
        raise ValueError("invalid pinned continuity source")
    path,head,count,origin,registrars,rp,witnesses,wp,propagators,pp=(source[k] for k in FIELDS)
    continuity._separate(path,origin)
    conn=continuity._open(path,False)
    try:
        state=continuity._state()
        previous,actual=continuity.GENESIS,0
        prefixes={}
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=148897792 THEN raw ELSE NULL END,digest "
                "FROM checkpoint_continuity ORDER BY seq"):
            if (actual>=continuity.MAX_EVENTS or seq!=actual+1 or prev!=previous
                    or type(raw) is not bytes or not 1<=len(raw)<=continuity.MAX_BYTES
                    or continuity._hash(previous,seq,raw)!=digest):
                raise ValueError("continuity source chain mismatch")
            event=json.loads(raw)
            if registry._canonical(event)!=raw:
                raise ValueError("noncanonical source event")
            state=continuity._check(event,state,previous,actual,origin,registrars,rp,
                                    witnesses,wp,propagators,pp)
            prefixes[seq]=(digest,{"frozen":state["frozen"],"conflict":state["conflict"],
                "divergence":state["divergence"],
                "blocked":sorted({v[0] for v in state["identities"]}) if state["frozen"] else []})
            actual,previous=seq,digest
            del event,raw
        if actual!=count or previous!=head:
            raise ValueError("independent continuity terminal mismatch")
        for field,target in (("keys","ids"),("organizations","orgs")):
            state[target].update(propagators[field] if field=="keys" else propagators[field].values())
        state["keys"].update(propagators["keys"].values())
        return prefixes,state
    finally:
        conn.close()


def _claim(source,prefixes,source_count,head,count,pin,nonce):
    digest,s=prefixes[source_count]
    if not s["frozen"] or not s["blocked"]:
        raise ValueError("no verified frozen successor")
    origin=source["origin"]
    return {"schema_version":"8.6.0","sender_head_sha256":origin["head"],
            "closure_sha256":origin["closure_pin"],"continuity_head_sha256":digest,
            "continuity_event_count":source_count,"registrar_roster_sha256":source["registrar_pin"],
            "checkpoint_roster_sha256":source["witness_pin"],
            "propagation_roster_sha256":source["propagation_pin"],"revocation_roster_sha256":pin,
            "previous_revocation_sha256":head,"previous_revocation_count":count,
            "blocked_successor_ids":s["blocked"],"historical_conflict_retained":s["conflict"],
            "historical_divergence_retained":s["divergence"],"quarantine_required":True,
            "challenge_sha256":nonce}


def _policy(witnesses,pin,state):
    if (not remote._hex(pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=pin
            or set(witnesses["keys"]).intersection(state["ids"])
            or set(witnesses["keys"].values()).intersection(state["keys"])
            or set(witnesses["organizations"].values()).intersection(state["orgs"])):
        raise ValueError("independent revocation role required")


def _check(event,source,prefixes,state,witnesses,pin,head,count,last,used,blocked):
    if type(event) is not dict or set(event)!={"claim","signatures"}:
        raise ValueError("invalid revocation envelope")
    c=event["claim"]
    n,nonce=c["continuity_event_count"],c["challenge_sha256"]
    if (type(n) is not int or n<=last or n not in prefixes or not remote._hex(nonce)
            or nonce in used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]
            or registry._canonical(c)!=registry._canonical(_claim(source,prefixes,n,head,count,pin,nonce))
            or not blocked.issubset(c["blocked_successor_ids"])):
        raise ValueError("revocation replay, rollback or binding mismatch")
    evidence._quorum(witnesses,event["signatures"],CLAIM_DOMAIN,registry._canonical(c),
                     state["keys"],state["orgs"])
    used.add(nonce)
    return n,set(c["blocked_successor_ids"])


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"successor_revocations":TABLE}
    expected.update({"revocation_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("revocation schema mismatch")


def _open(path,write):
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
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _scan(conn,head,count,source,prefixes,state,witnesses,pin):
    if not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS:
        raise ValueError("invalid revocation terminal anchor")
    _policy(witnesses,pin,state)
    previous,actual,last=GENESIS,0,0
    used,blocked=set(),set()
    for seq,prev,raw,digest in conn.execute(
            "SELECT seq,previous,CASE WHEN length(raw)<=32768 THEN raw ELSE NULL END,digest "
            "FROM successor_revocations ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous or type(raw) is not bytes
                or not 1<=len(raw)<=MAX_BYTES or _hash(previous,seq,raw)!=digest):
            raise ValueError("revocation chain mismatch")
        event=json.loads(raw)
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical revocation event")
        last,blocked=_check(event,source,prefixes,state,witnesses,pin,previous,actual,last,used,blocked)
        previous,actual=digest,seq
    if previous!=head or actual!=count:
        raise ValueError("independent revocation terminal mismatch")
    return last,used,blocked


def _separate(path,source):
    evidence._separate(path,source["path"])
    continuity._separate(path,source["origin"])


def prepare_compact_revocation(path,head,count,source,witnesses,witness_pin,nonce):
    conn=None
    try:
        source,witnesses=copy.deepcopy((source,witnesses))
        _separate(path,source)
        prefixes,state=_source(source)
        _policy(witnesses,witness_pin,state)
        if count==0 and head==GENESIS and not Path(path).exists():
            last,used,blocked=0,set(),set()
        else:
            conn=_open(path,False)
            last,used,blocked=_scan(conn,head,count,source,prefixes,state,witnesses,witness_pin)
        if (count>=MAX_EVENTS or source["count"]<=last or not remote._hex(nonce)
                or nonce in used|state["upstream"]|state["checkpoint_nonces"]|state["propagation_nonces"]):
            raise ValueError("stale source or consumed challenge")
        claim=_claim(source,prefixes,source["count"],head,count,witness_pin,nonce)
        if not blocked.issubset(claim["blocked_successor_ids"]):
            raise ValueError("blocked successor rollback")
        return _deny("compact revocation prepared hold",revocation_claim_prepared=True,claim=claim)
    except ERRORS:
        return _deny("compact revocation preparation denied")
    finally:
        if conn is not None:
            conn.close()


def record_compact_revocation(path,head,count,source,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        source,witnesses,signatures=copy.deepcopy((source,witnesses,signatures))
        _separate(path,source)
        prefixes,state=_source(source)
        conn=_open(path,True)
        last,used,blocked=_scan(conn,head,count,source,prefixes,state,witnesses,witness_pin)
        if count>=MAX_EVENTS:
            raise ValueError("revocation capacity")
        event={"claim":_claim(source,prefixes,source["count"],head,count,witness_pin,nonce),
               "signatures":signatures}
        n,blocked=_check(event,source,prefixes,state,witnesses,witness_pin,head,count,last,used,blocked)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("compact event capacity")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO successor_revocations VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("compact revocation recorded hold",revocation_registry_valid=True,
                     compact_revocation_recorded=True,successor_registry_frozen=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     blocked_successor_ids=sorted(blocked),revocation_head_sha256=terminal,
                     revocation_event_count=count+1,source_event_count=n,compact_event_bytes=len(raw))
    except ERRORS:
        return _deny("compact revocation recording unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_compact_revocations(path,head,count,source,witnesses,witness_pin):
    conn=None
    try:
        source,witnesses=copy.deepcopy((source,witnesses))
        _separate(path,source)
        prefixes,state=_source(source)
        conn=_open(path,False)
        if type(count) is not int or count<1:
            raise ValueError("empty revocation ledger")
        last,used,blocked=_scan(conn,head,count,source,prefixes,state,witnesses,witness_pin)
        return _deny("compact revocations audited hold",revocation_registry_valid=True,
                     successor_registry_frozen=True,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,blocked_successor_ids=sorted(blocked),
                     source_current=last==source["count"],source_event_count=last,
                     revocation_head_sha256=head,revocation_event_count=count)
    except ERRORS:
        return _deny("compact revocation audit denied")
    finally:
        if conn is not None:
            conn.close()
