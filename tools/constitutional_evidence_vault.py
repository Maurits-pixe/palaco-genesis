#!/usr/bin/env python3
"""v10.4 sealed snapshot custody and recovery; offline HOLD only."""
import contextlib
import hashlib
import importlib.util
import json
import re
import sqlite3
import tempfile
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec=importlib.util.spec_from_file_location("snapshot_v103",
    Path(__file__).with_name("constitutional_evidence_snapshot.py"))
snapshot=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(snapshot)
hex64=snapshot.assurance._hex
DOMAIN=b"PALACO-CONSTITUTIONAL-VAULT-V10.4\0"
CLAIM_DOMAIN=b"PALACO-CONSTITUTIONAL-CUSTODY-CLAIM-V10.4\0"
ROSTER_DOMAIN=b"PALACO-CONSTITUTIONAL-CUSTODIANS-V10.4\0"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
CHUNK=snapshot.CHUNK
MAX_HEADER=65536
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
HEADER="CREATE TABLE vault_header(seq INTEGER PRIMARY KEY CHECK(seq=1), manifest BLOB NOT NULL, envelope BLOB NOT NULL, seal TEXT NOT NULL)"
CHUNKS="CREATE TABLE vault_chunks(name TEXT NOT NULL, part INTEGER NOT NULL CHECK(part>=0), raw BLOB NOT NULL, PRIMARY KEY(name,part))"
FENCES={table+"_"+op.lower():
        "CREATE TRIGGER "+table+"_"+op.lower()+" BEFORE "+op+" ON "+table+
        " BEGIN SELECT RAISE(ABORT, 'sealed custody vault'); END"
        for table in ("vault_header","vault_chunks") for op in ("INSERT","UPDATE","DELETE")}
ERRORS=(OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError,
        MemoryError,sqlite3.Error,InvalidSignature)


def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def _digest(domain,value):
    return hashlib.sha256(domain+_canonical(value)).hexdigest()


def _deny(reason,**fields):
    return {"schema_version":"10.4.0","custody_prepared":False,"vault_recorded":False,
            "vault_integrity_valid":False,"vault_replay_valid":False,
            "external_custody_independence_proven":False,"global_freshness_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _roster(roster,pin):
    if (type(roster) is not dict or set(roster)!={"keys","organizations"}
            or not hex64(pin) or _digest(ROSTER_DOMAIN,roster)!=pin):
        raise ValueError("untrusted custody roster")
    k,o=roster["keys"],roster["organizations"]
    if (type(k) is not dict or type(o) is not dict or not 2<=len(k)<=8 or set(k)!=set(o)
            or any(type(i) is not str or not ID.fullmatch(i) for i in k)
            or any(not hex64(v) for v in k.values())
            or any(type(v) is not str or not ID.fullmatch(v) for v in o.values())
            or len(set(k.values()))!=len(k) or len(set(o.values()))!=len(o)):
        raise ValueError("distinct declared custody identities required")
    return k


def _claim(m,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce):
    _roster(roster,roster_pin)
    if (not hex64(root_pin) or m["root_sha256"]!=root_pin
            or type(generation) is not int or not 1<=generation<=2**31-1
            or not hex64(previous) or (generation==1)!=(previous==GENESIS)
            or not hex64(nonce)):
        raise ValueError("invalid external custody anchors")
    return {"schema_version":"10.4.0","manifest_sha256":manifest_pin,"root_sha256":root_pin,
            "generation":generation,"previous_vault_sha256":previous,
            "custody_roster_sha256":roster_pin,"challenge_sha256":nonce,
            "file_count":len(m["files"]),"snapshot_bytes":sum(x["size"] for x in m["files"]),
            "authorization_granted":False,"release":"HOLD"}


def _verify(c,signatures,roster,roster_pin):
    keys=_roster(roster,roster_pin)
    if type(signatures) is not dict or set(signatures)!=set(keys):
        raise ValueError("complete custody signatures required")
    for identity,key in keys.items():
        s=signatures[identity]
        if type(s) is not str or not re.fullmatch(r"[0-9a-f]{128}",s):
            raise ValueError("invalid signature encoding")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(s),CLAIM_DOMAIN+_canonical(c))


def prepare_custody(source,manifest_raw,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce):
    try:
        m=snapshot._manifest(manifest_raw,manifest_pin)
        c=_claim(m,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce)
        with snapshot.snapshot(source,m):
            pass
        return _deny("custody prepared hold",custody_prepared=True,claim=c)
    except ERRORS:
        return _deny("custody preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    if actual!={"vault_header":HEADER,"vault_chunks":CHUNKS,**FENCES}:
        raise ValueError("vault schema mismatch")


def _separate(path,source):
    p=Path(path)
    if p.is_symlink() or p.resolve().is_relative_to(Path(source).resolve()):
        raise ValueError("vault must be outside source directory")
    if p.exists() and (not p.is_file() or p.stat().st_nlink!=1):
        raise ValueError("unexpected vault file")


def _chunks(conn,m,target=None):
    rows=iter(conn.execute("SELECT name,part,CASE WHEN length(raw)<=? THEN raw ELSE NULL END "
                           "FROM vault_chunks ORDER BY name,part",(CHUNK,)))
    for f in m["files"]:
        h=hashlib.sha256()
        remaining=f["size"]
        part=0
        with contextlib.ExitStack() as stack:
            out=stack.enter_context((target/f["name"]).open("xb")) if target is not None else None
            while remaining:
                n=min(CHUNK,remaining)
                row=next(rows,None)
                if (row is None or row[0]!=f["name"] or row[1]!=part
                        or type(row[2]) is not bytes or len(row[2])!=n):
                    raise ValueError("invalid ordered vault chunk")
                h.update(row[2])
                if out is not None:
                    out.write(row[2])
                remaining-=n
                part+=1
        if h.hexdigest()!=f["sha256"]:
            raise ValueError("vault file digest mismatch")
    if next(rows,None) is not None:
        raise ValueError("unexpected vault chunk")


def record_vault(path,source,manifest_raw,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce,signatures):
    conn=None
    try:
        _separate(path,source)
        m=snapshot._manifest(manifest_raw,manifest_pin)
        c=_claim(m,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce)
        _verify(c,signatures,roster,roster_pin)
        envelope=_canonical({"claim":c,"signatures":signatures})
        if len(envelope)>MAX_HEADER:
            raise ValueError("vault envelope capacity")
        seal=hashlib.sha256(DOMAIN+envelope).hexdigest()
        with snapshot.snapshot(source,m) as directory:
            conn=sqlite3.connect(path,isolation_level=None,timeout=5)
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
                raise ValueError("vault already initialized")
            if conn.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
                raise ValueError("unexpected vault journal mode")
            conn.execute(HEADER)
            conn.execute(CHUNKS)
            conn.execute("INSERT INTO vault_header VALUES (1,?,?,?)",(manifest_raw,envelope,seal))
            for f in m["files"]:
                with (directory/f["name"]).open("rb") as src:
                    part=0
                    while True:
                        raw=src.read(CHUNK)
                        if not raw:
                            break
                        conn.execute("INSERT INTO vault_chunks VALUES (?,?,?)",(f["name"],part,raw))
                        part+=1
            for sql in FENCES.values():
                conn.execute(sql)
            _schema(conn)
            _chunks(conn,m)
        # Snapshot post-check completed before commit.
        conn.execute("COMMIT")
        return _deny("vault sealed hold",vault_recorded=True,vault_integrity_valid=True,
                     vault_sha256=seal,generation=generation)
    except ERRORS:
        return _deny("vault commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _read(path,expected_seal,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce,target=None):
    if not hex64(expected_seal):
        raise ValueError("external seal required")
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(manifest)<=? THEN manifest ELSE NULL END,"
                          "CASE WHEN length(envelope)<=? THEN envelope ELSE NULL END,seal "
                          "FROM vault_header LIMIT 2",(snapshot.MAX_MANIFEST,MAX_HEADER)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes or type(rows[0][2]) is not bytes:
            raise ValueError("invalid vault header")
        _,raw,envelope,seal=rows[0]
        if seal!=expected_seal or hashlib.sha256(DOMAIN+envelope).hexdigest()!=seal:
            raise ValueError("external vault seal mismatch")
        m=snapshot._manifest(raw,manifest_pin)
        c=_claim(m,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce)
        e=snapshot.assurance._decode(envelope)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or _canonical(e)!=envelope
                or _canonical(e["claim"])!=_canonical(c)):
            raise ValueError("vault claim mismatch")
        _verify(c,e["signatures"],roster,roster_pin)
        _chunks(conn,m,target)
        return raw,m
    finally:
        conn.close()


def audit_vault(path,expected_seal,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce):
    try:
        _,m=_read(path,expected_seal,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce)
        return _deny("vault custody audited hold",vault_integrity_valid=True,vault_sha256=expected_seal,
                     generation=generation,file_count=len(m["files"]))
    except ERRORS:
        return _deny("vault audit denied")


def replay_vault(path,expected_seal,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce,
                 seconds=120,memory_mib=1024):
    try:
        snapshot.assurance._limits(seconds,memory_mib)
        with tempfile.TemporaryDirectory(prefix="palaco-vault-restore-") as tmp:
            directory=Path(tmp)
            raw,m=_read(path,expected_seal,manifest_pin,root_pin,generation,previous,roster,roster_pin,nonce,directory)
            snapshot._check(directory,m)
            report=snapshot.run_snapshot(directory,raw,manifest_pin,root_pin,seconds,memory_mib)
            if (report.get("snapshot_replay_valid") is not True
                    or report.get("snapshot_integrity_valid") is not True
                    or report.get("manifest_sha256")!=manifest_pin
                    or report.get("authorization_granted") is not False or report.get("release")!="HOLD"):
                return _deny("custody restored but historical replay denied",vault_integrity_valid=True)
            snapshot._check(directory,m)
        return _deny("vault restored and replayed hold",vault_integrity_valid=True,vault_replay_valid=True,
                     vault_sha256=expected_seal,generation=generation,replay_report=report)
    except ERRORS:
        return _deny("vault restoration denied")
