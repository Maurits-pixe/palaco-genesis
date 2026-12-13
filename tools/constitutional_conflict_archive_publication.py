#!/usr/bin/env python3
"""v11.2 durable single-publication intent and independently signed completion."""
import copy
import hashlib
import importlib.util
import os
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("custody_v111",
    Path(__file__).with_name("constitutional_conflict_evidence_custody.py"))
custody=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(custody)
vault,succession=custody.vault,custody.succession
ERRORS=custody.ERRORS
INTENT_DOMAIN=b"PALACO-CONFLICT-PUBLICATION-INTENT-V11.2\0"
RECEIPT_DOMAIN=b"PALACO-CONFLICT-PUBLICATION-RECEIPT-V11.2\0"
MAX_META=65536
TABLES={
    "intent":"CREATE TABLE intent(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, meta BLOB NOT NULL, digest TEXT NOT NULL)",
    "completion":"CREATE TABLE completion(seq INTEGER PRIMARY KEY CHECK(seq=1), meta BLOB NOT NULL, digest TEXT NOT NULL)"}
FENCES={}
for table in TABLES:
    for op in ("UPDATE","DELETE","INSERT"):
        name=table+"_no_"+op.lower()
        when=" WHEN EXISTS (SELECT 1 FROM "+table+")" if op=="INSERT" else ""
        FENCES[name]="CREATE TRIGGER "+name+" BEFORE "+op+" ON "+table+when+" BEGIN SELECT RAISE(ABORT, 'sealed publication'); END"


def _deny(reason,**fields):
    return {"schema_version":"11.2.0","intent_prepared":False,"intent_recorded":False,
            "copies_verified":False,"receipt_prepared":False,"publication_recorded":False,
            "publication_valid":False,"conflict_quarantine_required":True,
            "external_publication_proven":False,"global_freshness_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _locations(journal,primary,replica,sources=()):
    p,q=custody._paths(primary,replica,sources)
    j=Path(journal)
    if j.is_symlink() or str(j.resolve()) in sources:
        raise ValueError("journal aliases source")
    paths=[j,p,q]
    if len({str(x.resolve()) for x in paths})!=3:
        raise ValueError("publication paths alias")
    for x in paths:
        if x.is_symlink() or not x.is_absolute() or x!=x.resolve():
            raise ValueError("canonical absolute path required")
        if x.exists() and (not x.is_file() or x.stat().st_nlink!=1):
            raise ValueError("invalid publication path")
    return [str(x) for x in paths]


def _plan(raw,locations,custodians,custody_pin,nonce,signatures,
          publishers,publisher_pin,publication_nonce,head,count):
    c=custody._claim(raw,custodians,custody_pin,nonce,head,count)
    succession._signatures(custodians,signatures,custody.CLAIM_DOMAIN,c)
    if nonce==publication_nonce or succession._overlap(succession._roles(custodians),succession._roles(publishers)):
        raise ValueError("independent publication quorum required")
    # Full historical replay also checks publisher role separation.
    custody._claim(raw,publishers,publisher_pin,publication_nonce,head,count)
    return {"schema_version":"11.2.0","locations":locations,"custody_claim":c,
            "custody_signatures":signatures,"publisher_roster_sha256":publisher_pin,
            "publication_challenge_sha256":publication_nonce,
            "authorization_granted":False,"release":"HOLD"}


def _prepare(journal,primary,replica,config,custodians,custody_pin,nonce,signatures,
             publishers,publisher_pin,publication_nonce):
    raw,sources=custody._capture(config)
    paths=_locations(journal,primary,replica,sources)
    plan=_plan(raw,paths,custodians,custody_pin,nonce,signatures,publishers,
               publisher_pin,publication_nonce,config["head"],config["count"])
    return raw,plan


def prepare_publication(**kwargs):
    try:
        _,plan=_prepare(**copy.deepcopy(kwargs))
        return _deny("intent prepared hold",intent_prepared=True,claim=plan)
    except ERRORS:
        return _deny("intent preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    if actual!={**TABLES,**FENCES}:
        raise ValueError("publication schema mismatch")


def _open(journal,write,create=False):
    p=Path(journal)
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink!=1)):
        raise ValueError("invalid journal")
    conn=sqlite3.connect(p.resolve().as_uri()+("?mode=rwc" if create else "?mode=rw" if write else "?mode=ro"),
                         uri=True,isolation_level=None,timeout=5)
    try:
        if write:
            if conn.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
                raise ValueError("rollback journal mode required")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            if create and not conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
                for sql in (*TABLES.values(),*FENCES.values()):
                    conn.execute(sql)
        else:
            conn.execute("BEGIN")
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _envelope(claim,signatures,domain):
    raw=vault._canonical({"claim":claim,"signatures":signatures})
    if not 1<=len(raw)<=MAX_META:
        raise ValueError("publication metadata capacity")
    return raw,hashlib.sha256(domain+raw).hexdigest()


def _decode(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_META:
        raise ValueError("invalid metadata")
    e=vault.snapshot.assurance._decode(raw)
    if type(e) is not dict or set(e)!={"claim","signatures"} or vault._canonical(e)!=raw:
        raise ValueError("noncanonical metadata")
    return e


def record_intent(intent_signatures,expected_intent_pin,**kwargs):
    conn=None
    try:
        kwargs,intent_signatures=copy.deepcopy((kwargs,intent_signatures))
        raw,plan=_prepare(**kwargs)
        succession._signatures(kwargs["publishers"],intent_signatures,INTENT_DOMAIN,plan)
        meta,digest=_envelope(plan,intent_signatures,INTENT_DOMAIN)
        if digest!=expected_intent_pin:
            raise ValueError("independent intent anchor mismatch")
        if any(Path(p).exists() for p in plan["locations"][1:]):
            raise ValueError("archive destination already exists")
        conn=_open(kwargs["journal"],True,True)
        conn.execute("INSERT INTO intent VALUES(1,?,?,?)",(raw,meta,digest))
        conn.execute("COMMIT")
        return _deny("durable pending intent hold",intent_recorded=True,intent_sha256=digest)
    except ERRORS:
        return _deny("intent commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _load(conn,journal,expected_intent_pin,expected_archive_pin,expected_head,expected_count,
          custodians,custody_pin,publishers,publisher_pin):
    rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=? THEN raw END,"
        "CASE WHEN length(meta)<=? THEN meta END,digest FROM intent LIMIT 2",
        (custody.MAX_PACKAGE,MAX_META)).fetchall()
    if len(rows)!=1 or rows[0][0]!=1:
        raise ValueError("missing sealed intent")
    _,raw,meta,digest=rows[0]
    if type(raw) is not bytes or type(meta) is not bytes or digest!=expected_intent_pin or hashlib.sha256(INTENT_DOMAIN+meta).hexdigest()!=digest:
        raise ValueError("intent anchor mismatch")
    e=_decode(meta)
    c=e["claim"]
    loc=_locations(journal,*c["locations"][1:])
    if loc!=c["locations"]:
        raise ValueError("publication location mismatch")
    cc=c["custody_claim"]
    rebuilt=_plan(raw,loc,custodians,custody_pin,cc["challenge_sha256"],c["custody_signatures"],
                  publishers,publisher_pin,c["publication_challenge_sha256"],expected_head,expected_count)
    if vault._canonical(c)!=vault._canonical(rebuilt) or cc["archive_sha256"]!=expected_archive_pin:
        raise ValueError("publication claim mismatch")
    succession._signatures(publishers,e["signatures"],INTENT_DOMAIN,c)
    return raw,c,digest


def _verify_files(raw,paths,repair,sync=False):
    identities=[]
    for name in paths:
        p=Path(name)
        if repair and not p.exists() and not p.is_symlink():
            custody._write(p,raw)
        data,identity=custody._read(p,custody.MAX_PACKAGE)
        if data!=raw:
            raise ValueError("existing copy differs")
        if repair or sync:
            # Also make a previously created exact copy durable before receipt preparation.
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:
                if (os.fstat(fd).st_dev,os.fstat(fd).st_ino)!=identity:
                    raise ValueError("copy changed")
                os.fsync(fd)
            finally:
                os.close(fd)
            parent=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        identities.append(identity)
    if len(set(identities))!=2:
        raise ValueError("aliased archive copies")
    for name,identity in zip(paths,identities):
        if custody._read(name,custody.MAX_PACKAGE)!=(raw,identity):
            raise ValueError("archive changed during verification")


def _receipt(c,digest):
    return {"schema_version":"11.2.0","intent_sha256":digest,
            "archive_sha256":c["custody_claim"]["archive_sha256"],
            "ledger_head_sha256":c["custody_claim"]["ledger_head_sha256"],
            "event_count":c["custody_claim"]["event_count"],
            "historical_conflict_recorded":c["custody_claim"]["historical_conflict_recorded"],
            "locations":c["locations"],"publisher_roster_sha256":c["publisher_roster_sha256"],
            "publication_challenge_sha256":c["publication_challenge_sha256"],
            "authorization_granted":False,"release":"HOLD"}


def _operate(journal,expected_intent_pin,expected_archive_pin,expected_head,expected_count,
             custodians,custody_pin,publishers,publisher_pin,operation,
             receipt_signatures=None,expected_receipt_pin=None):
    conn=None
    try:
        custodians,publishers,receipt_signatures=copy.deepcopy((custodians,publishers,receipt_signatures))
        conn=_open(journal,operation!="audit")
        raw,c,digest=_load(conn,journal,expected_intent_pin,expected_archive_pin,expected_head,
                          expected_count,custodians,custody_pin,publishers,publisher_pin)
        rows=conn.execute("SELECT seq,CASE WHEN length(meta)<=? THEN meta END,digest FROM completion LIMIT 2",
                          (MAX_META,)).fetchall()
        claim=_receipt(c,digest)
        if operation=="audit":
            if len(rows)!=1 or rows[0][0]!=1:
                raise ValueError("publication pending")
            _,meta,pin=rows[0]
            e=_decode(meta)
            if (pin!=expected_receipt_pin or hashlib.sha256(RECEIPT_DOMAIN+meta).hexdigest()!=pin
                    or vault._canonical(e["claim"])!=vault._canonical(claim)):
                raise ValueError("receipt anchor mismatch")
            succession._signatures(publishers,e["signatures"],RECEIPT_DOMAIN,claim)
            _verify_files(raw,c["locations"][1:],False)
            return _deny("completed publication verified hold",copies_verified=True,publication_valid=True,
                         receipt_sha256=pin,claim=claim)
        if rows:
            raise ValueError("publication already completed")
        if operation=="recover":
            # Never create a missing copy if the other existing copy is inconsistent.
            for name in c["locations"][1:]:
                p=Path(name)
                if (p.exists() or p.is_symlink()) and custody._read(p,custody.MAX_PACKAGE)[0]!=raw:
                    raise ValueError("existing copy differs")
            _verify_files(raw,c["locations"][1:],True)
            return _deny("copies verified, independent receipt required",copies_verified=True,
                         receipt_prepared=True,claim=claim)
        succession._signatures(publishers,receipt_signatures,RECEIPT_DOMAIN,claim)
        meta,pin=_envelope(claim,receipt_signatures,RECEIPT_DOMAIN)
        if pin!=expected_receipt_pin:
            raise ValueError("independent receipt anchor mismatch")
        _verify_files(raw,c["locations"][1:],False,sync=True)
        conn.execute("INSERT INTO completion VALUES(1,?,?)",(meta,pin))
        conn.execute("COMMIT")
        return _deny("publication receipt committed hold",copies_verified=True,publication_recorded=True,
                     publication_valid=True,receipt_sha256=pin,claim=claim)
    except ERRORS:
        return _deny("publication operation denied or commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def recover_publication(**kwargs):
    return _operate(**kwargs,operation="recover")


def finalize_publication(**kwargs):
    return _operate(**kwargs,operation="finalize")


def audit_publication(**kwargs):
    return _operate(**kwargs,operation="audit")
