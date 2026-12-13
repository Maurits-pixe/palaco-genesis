#!/usr/bin/env python3
"""v11.3 monotonic publication registry, with fully replayed historical prefixes."""
import copy
import hashlib
import importlib.util
import sqlite3
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("publication_v112",
    Path(__file__).with_name("constitutional_conflict_archive_publication.py"))
publication=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publication)
custody,vault,succession=publication.custody,publication.vault,publication.succession
continuity=custody.continuity
ERRORS=publication.ERRORS
hex64=custody.fork.hex64
ORIGIN_DOMAIN=b"PALACO-CONFLICT-PUBLICATION-REGISTRY-ORIGIN-V11.3\0"
DOMAIN=b"PALACO-CONFLICT-PUBLICATION-REGISTRY-V11.3\0"
CLAIM_DOMAIN=b"PALACO-CONFLICT-PUBLICATION-SUCCESSOR-V11.3\0"
MAX_EVENTS=continuity.MAX_EVENTS
MAX_META=65536
FIELDS={"journal","expected_intent_pin","expected_archive_pin","expected_head","expected_count",
        "custodians","custody_pin","publishers","publisher_pin","expected_receipt_pin"}
TABLE="CREATE TABLE publication_events(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 8), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER publication_no_"+op.lower()+" BEFORE "+op+
        " ON publication_events BEGIN SELECT RAISE(ABORT, 'sealed registry event'); END"
        for op in ("UPDATE","DELETE")}
# INSERT OR REPLACE must not bypass DELETE triggers when recursive_triggers is off.
INSERT_FENCE="CREATE TRIGGER publication_no_replace BEFORE INSERT ON publication_events WHEN EXISTS (SELECT 1 FROM publication_events WHERE seq=NEW.seq OR digest=NEW.digest) BEGIN SELECT RAISE(ABORT, 'duplicate registry event'); END"


def _deny(reason,**fields):
    return {"schema_version":"11.3.0","history_valid":False,"successor_prepared":False,
            "successor_recorded":False,"comparison_valid":False,"fork_detected":False,
            "conflict_quarantine_required":True,"operational_quarantine_enforced":False,
            "global_freshness_proven":False,"external_independence_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _origin(history_origin,witnesses,witness_pin):
    if not hex64(history_origin):
        raise ValueError("independent history origin required")
    vault._roster(witnesses,witness_pin)
    origin=vault._digest(ORIGIN_DOMAIN,{"history_origin_sha256":history_origin,
                                      "witness_roster_sha256":witness_pin})
    return {"origin":origin,"history_origin":history_origin,"head":origin,"count":0,
            "prefix":[],"conflict":False,"nonces":set(),"receipts":set()}


def _result(s,**fields):
    return _deny("registry verified hold",history_valid=True,origin_sha256=s["origin"],
                 registry_head_sha256=s["head"],publication_count=s["count"],
                 historical_event_count=len(s["prefix"]),
                 historical_head_sha256=s["prefix"][-1] if s["prefix"] else s["history_origin"],
                 historical_conflict_recorded=s["conflict"],**fields)


def prepare_origin(history_origin,witnesses,witness_pin):
    try:
        return _result(_origin(*copy.deepcopy((history_origin,witnesses,witness_pin))))
    except ERRORS:
        return _deny("origin denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"publication_events":TABLE,"publication_no_replace":INSERT_FENCE}
    expected.update({"publication_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("registry schema mismatch")


def _open(path,write,genesis):
    p=Path(path)
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink!=1)):
        raise ValueError("invalid registry file")
    if not write and not p.exists() and genesis:
        return None
    mode="rwc" if write and genesis else "rw" if write else "ro"
    conn=sqlite3.connect(p.resolve().as_uri()+"?mode="+mode,uri=True,isolation_level=None,timeout=5)
    try:
        if write:
            if conn.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
                raise ValueError("rollback journal mode required")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            if genesis and not conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
                conn.execute(TABLE)
                for sql in (*FENCES.values(),INSERT_FENCE):
                    conn.execute(sql)
        else:
            conn.execute("BEGIN")
            if genesis and not conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
                conn.close()
                return None
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _separate(path,locations):
    p=Path(path)
    for name in locations:
        q=Path(name)
        if p.resolve()==q.resolve() or (p.exists() and q.exists() and p.samefile(q)):
            raise ValueError("registry aliases publication")


def _prefix(raw,origin,head,count):
    # The caller has already replayed these exact package bytes using v11.1.
    obj=custody._decode(raw)
    cfg=obj["config"]
    if cfg["head"]!=head or cfg["count"]!=count or not 1<=count<=MAX_EVENTS:
        raise ValueError("historical scope mismatch")
    with tempfile.TemporaryDirectory(prefix="palaco-publication-prefix-") as tmp:
        path=Path(tmp)/"history.sqlite"
        path.write_bytes(bytes.fromhex(obj["files"][cfg["path"]]))
        conn=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        try:
            conn.execute("BEGIN")
            continuity._schema(conn)
            rows=conn.execute("SELECT seq,previous,CASE WHEN length(raw)<=? THEN raw END,digest "
                              "FROM conflict_events ORDER BY seq LIMIT 9",(continuity.MAX_BYTES,)).fetchall()
            if len(rows)!=count:
                raise ValueError("historical count mismatch")
            prefix,nonces=[],set()
            previous=origin
            for seq,prev,event,digest in rows:
                if (seq!=len(prefix)+1 or prev!=previous or type(event) is not bytes
                        or continuity._digest(previous,seq,event)!=digest):
                    raise ValueError("historical prefix mismatch")
                e=vault.snapshot.assurance._decode(event)
                if vault._canonical(e)!=event:
                    raise ValueError("noncanonical historical event")
                nonce=e["claim"]["comparison"]["challenge_sha256"]
                if not hex64(nonce) or nonce in nonces:
                    raise ValueError("invalid historical challenge")
                nonces.add(nonce)
                prefix.append(digest)
                previous=digest
            if previous!=head:
                raise ValueError("historical head mismatch")
            return prefix,nonces
        finally:
            conn.close()


def _capture(path,descriptor,witnesses,witness_pin,nonce,history_origin):
    if type(descriptor) is not dict or set(descriptor)!=FIELDS or not hex64(nonce):
        raise ValueError("invalid publication descriptor")
    d=descriptor
    _separate(path,[d["journal"]])
    for roster in (d["custodians"],d["publishers"]):
        if succession._overlap(succession._roles(roster),succession._roles(witnesses)):
            raise ValueError("registry witnesses overlap publication roles")
    conn=publication._open(d["journal"],False)
    try:
        raw,c,intent=publication._load(conn,**{k:v for k,v in d.items() if k!="expected_receipt_pin"})
        _separate(path,c["locations"])
        rows=conn.execute("SELECT seq,CASE WHEN length(meta)<=? THEN meta END,digest "
                          "FROM completion LIMIT 2",(publication.MAX_META,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1:
            raise ValueError("publication not completed")
        _,meta,pin=rows[0]
        e=publication._decode(meta)
        receipt=publication._receipt(c,intent)
        if (pin!=d["expected_receipt_pin"] or hashlib.sha256(publication.RECEIPT_DOMAIN+meta).hexdigest()!=pin
                or vault._canonical(e["claim"])!=vault._canonical(receipt)):
            raise ValueError("completed receipt mismatch")
        succession._signatures(d["publishers"],e["signatures"],publication.RECEIPT_DOMAIN,receipt)
        publication._verify_files(raw,c["locations"][1:],False)
        # Reuse full v11.1 replay for declared registry witness independence.
        check=custody._claim(raw,witnesses,witness_pin,nonce,d["expected_head"],d["expected_count"])
        if check["origin_sha256"]!=history_origin or check["archive_sha256"]!=d["expected_archive_pin"]:
            raise ValueError("independent archive scope mismatch")
        prefix,historical_nonces=_prefix(raw,history_origin,d["expected_head"],d["expected_count"])
        nonces={nonce,c["custody_claim"]["challenge_sha256"],c["publication_challenge_sha256"]}
        if len(nonces)!=3 or nonces & historical_nonces:
            raise ValueError("challenge domain reuse")
        return {"receipt_sha256":pin,"intent_sha256":intent,
                "archive_sha256":check["archive_sha256"],"history_origin_sha256":history_origin,
                "history_head_sha256":d["expected_head"],"history_event_count":d["expected_count"],
                "history_event_digests":prefix,"historical_conflict_recorded":check["historical_conflict_recorded"],
                "custody_roster_sha256":d["custody_pin"],"publisher_roster_sha256":d["publisher_pin"],
                "custody_challenge_sha256":c["custody_claim"]["challenge_sha256"],
                "publication_challenge_sha256":c["publication_challenge_sha256"]},nonces,historical_nonces
    finally:
        conn.close()


def _claim(s,path,descriptor,witnesses,witness_pin,nonce):
    if s["count"]>=MAX_EVENTS or nonce in s["nonces"]:
        raise ValueError("registry capacity or challenge reuse")
    p,nonces,historical_nonces=_capture(path,descriptor,witnesses,witness_pin,nonce,s["history_origin"])
    prefix=p["history_event_digests"]
    if (len(prefix)<=len(s["prefix"]) or prefix[:len(s["prefix"])]!=s["prefix"]
            or (s["conflict"] and not p["historical_conflict_recorded"])
            or p["receipt_sha256"] in s["receipts"] or nonces & s["nonces"]
            or historical_nonces & s["nonces"]):
        raise ValueError("not a strict historical successor")
    return {"schema_version":"11.3.0","origin_sha256":s["origin"],
            "previous_registry_sha256":s["head"],"previous_publication_count":s["count"],
            "generation":s["count"]+1,"publication":p,"witness_roster_sha256":witness_pin,
            "challenge_sha256":nonce,"authorization_granted":False,"release":"HOLD"}


def _digest(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(4,"big")+raw).hexdigest()


def _apply(s,c,raw):
    p=c["publication"]
    s["head"]=_digest(s["head"],s["count"]+1,raw)
    s["count"]+=1
    s["prefix"]=p["history_event_digests"]
    s["conflict"]=p["historical_conflict_recorded"]
    s["nonces"].update((c["challenge_sha256"],p["custody_challenge_sha256"],p["publication_challenge_sha256"]))
    s["receipts"].add(p["receipt_sha256"])


def _scan(conn,s,head,count,history,path,witnesses,witness_pin):
    rows=[] if conn is None else conn.execute(
        "SELECT seq,previous,CASE WHEN length(raw)<=? THEN raw END,digest "
        "FROM publication_events ORDER BY seq LIMIT 9",(MAX_META,)).fetchall()
    if len(rows)!=count:
        raise ValueError("independent registry count mismatch")
    for (seq,previous,raw,digest),descriptor in zip(rows,history):
        if (seq!=s["count"]+1 or previous!=s["head"] or type(raw) is not bytes
                or digest!=_digest(previous,seq,raw)):
            raise ValueError("registry chain mismatch")
        e=publication._decode(raw)
        c=_claim(s,path,descriptor,witnesses,witness_pin,e["claim"]["challenge_sha256"])
        if vault._canonical(c)!=vault._canonical(e["claim"]):
            raise ValueError("registry claim mismatch")
        succession._signatures(witnesses,e["signatures"],CLAIM_DOMAIN,c)
        _apply(s,c,raw)
    if s["head"]!=head:
        raise ValueError("independent registry head mismatch")


def _signed(s,path,descriptor,witnesses,witness_pin,nonce,signatures):
    c=_claim(s,path,descriptor,witnesses,witness_pin,nonce)
    succession._signatures(witnesses,signatures,CLAIM_DOMAIN,c)
    raw=vault._canonical({"claim":c,"signatures":signatures})
    if not 1<=len(raw)<=MAX_META:
        raise ValueError("registry event capacity")
    return c,raw


def _operate(path,head,count,history,history_origin,witnesses,witness_pin,
             descriptor=None,nonce=None,signatures=None,operation="audit",right=None):
    conn=None
    try:
        history,witnesses,descriptor,signatures,right=copy.deepcopy((history,witnesses,descriptor,signatures,right))
        if (type(count) is not int or not 0<=count<=MAX_EVENTS or not hex64(head)
                or type(history) is not list or len(history)!=count):
            raise ValueError("independent anchors required")
        s=_origin(history_origin,witnesses,witness_pin)
        conn=_open(path,operation=="record",count==0 and head==s["origin"])
        _scan(conn,s,head,count,history,path,witnesses,witness_pin)
        if operation=="audit":
            return _result(s)
        if operation=="prepare":
            c=_claim(s,path,descriptor,witnesses,witness_pin,nonce)
            return _deny("successor prepared hold",successor_prepared=True,claim=c)
        c,raw=_signed(s,path,descriptor,witnesses,witness_pin,nonce,signatures)
        if operation=="compare":
            if type(right) is not dict or set(right)!={"descriptor","nonce","signatures"}:
                raise ValueError("invalid second successor")
            other,_=_signed(s,path,right["descriptor"],witnesses,witness_pin,right["nonce"],right["signatures"])
            a,b=c["publication"]["history_event_digests"],other["publication"]["history_event_digests"]
            common=0
            for x,y in zip(a,b):
                if x!=y:
                    break
                common+=1
            forked=common<min(len(a),len(b))
            relation="FORK" if forked else ("IDENTICAL_HISTORY" if a==b else "PREFIX")
            return _deny("signed successors compared hold",comparison_valid=True,fork_detected=forked,
                         relation=relation,common_prefix_count=common,
                         distinct_publication_claims=c["publication"]!=other["publication"])
        _apply(s,c,raw)
        conn.execute("INSERT INTO publication_events VALUES(?,?,?,?)",(s["count"],head,raw,s["head"]))
        conn.execute("COMMIT")
        return _result(s,successor_recorded=True)
    except ERRORS:
        return _deny("registry operation denied or commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def prepare_successor(**kwargs):
    return _operate(**kwargs,operation="prepare")


def record_successor(**kwargs):
    return _operate(**kwargs,operation="record")


def audit_registry(**kwargs):
    return _operate(**kwargs,operation="audit")


def compare_successors(**kwargs):
    return _operate(**kwargs,operation="compare")
