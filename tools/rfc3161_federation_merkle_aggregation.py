#!/usr/bin/env python3
"""v9.8 bounded second-level reconciliation with Merkle membership proofs."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("shards_v97",
    Path(__file__).with_name("rfc3161_federation_shard_reconciliation.py"))
shards=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shards)
receipt,remote,registry,evidence=shards.receipt,shards.remote,shards.registry,shards.evidence
ERRORS=shards.ERRORS
DOMAIN=b"PALACO-FEDERATION-MERKLE-AGGREGATION-V9.8\x00"
ROSTER_DOMAIN=b"PALACO-FEDERATION-AGGREGATION-WITNESSES-V9.8\x00"
CLAIM_DOMAIN=b"PALACO-FEDERATION-AGGREGATION-CLAIM-V9.8\x00"
LEAF=b"PALACO-FEDERATION-MERKLE-LEAF-V9.8\x00"
NODE=b"PALACO-FEDERATION-MERKLE-NODE-V9.8\x00"
ROOT=b"PALACO-FEDERATION-MERKLE-ROOT-V9.8\x00"
MAX_CHILDREN,MAX_BYTES=8,262144
FIELDS={"path","pin","views","manifest_pin","witnesses","witness_pin","nonce"}
TABLE="CREATE TABLE federation_aggregation(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER aggregation_no_"+op.lower()+" BEFORE "+op+
        " ON federation_aggregation BEGIN SELECT RAISE(ABORT, 'sealed federation aggregation'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**shards._deny(reason),"aggregation_prepared":False,"aggregation_recorded":False,
            "aggregation_valid":False,"global_distribution_complete":False,**fields}


def _h(domain,data):
    return hashlib.sha256(domain+data).digest()


def _levels(pins):
    if (type(pins) is not list or not 1<=len(pins)<=MAX_CHILDREN
            or any(not remote._hex(x) for x in pins) or pins!=sorted(set(pins))):
        raise ValueError("invalid canonical leaf set")
    levels=[[_h(LEAF,bytes.fromhex(x)) for x in pins]]
    while len(levels[-1])>1:
        row=levels[-1]
        levels.append([_h(NODE,row[i]+row[min(i+1,len(row)-1)]) for i in range(0,len(row),2)])
    return levels


def merkle_root(pins):
    return _h(ROOT,len(pins).to_bytes(4,"big")+_levels(pins)[-1][0]).hex()


def membership_proof(pins,index):
    levels=_levels(pins)
    if type(index) is not int or not 0<=index<len(pins):
        raise ValueError("invalid leaf index")
    pos=index
    siblings=[]
    for row in levels[:-1]:
        siblings.append(row[min(pos^1,len(row)-1)].hex())
        pos//=2
    return {"index":index,"count":len(pins),"siblings":siblings}


def verify_membership(pin,proof,expected_root):
    try:
        if (not remote._hex(pin) or not remote._hex(expected_root)
                or type(proof) is not dict or set(proof)!={"index","count","siblings"}):
            return False
        i,n,items=proof["index"],proof["count"],proof["siblings"]
        if (type(n) is not int or type(i) is not int or not 1<=n<=MAX_CHILDREN
                or not 0<=i<n or type(items) is not list or len(items)!=(n-1).bit_length()
                or any(not remote._hex(x) for x in items)):
            return False
        value=_h(LEAF,bytes.fromhex(pin))
        width=n
        for sibling in items:
            other=bytes.fromhex(sibling)
            if i^1>=width and other!=value:
                return False
            value=_h(NODE,other+value if i%2 else value+other)
            i//=2
            width=(width+1)//2
        return _h(ROOT,n.to_bytes(4,"big")+value).hex()==expected_root
    except ERRORS:
        return False


def _capture(child,context):
    p=child["path"]
    c,roles,ctx=shards._proposal(p,child["views"],context,child["manifest_pin"],
        child["witnesses"],child["witness_pin"],child["nonce"],include_context=True)
    conn=sqlite3.connect(Path(p).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        shards._schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=131072 THEN raw ELSE NULL END,digest "
                          "FROM shard_reconciliation LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid reconciliation row")
        _,raw,digest=rows[0]
        if digest!=child["pin"] or hashlib.sha256(shards.DOMAIN+raw).hexdigest()!=digest:
            raise ValueError("independent child pin mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(c)):
            raise ValueError("child claim mismatch")
        evidence._quorum(child["witnesses"],e["signatures"],shards.CLAIM_DOMAIN,
                         registry._canonical(c),roles[1],roles[2])
    finally:
        conn.close()
    ctx["local"]=shards._merge(ctx["local"],shards._roster_sets(child["witnesses"]))
    ctx["used"].add(child["nonce"])
    return c,ctx


def _proposal(path,children,context,witnesses,witness_pin,nonce,*,include_context=False):
    if type(children) is not list or not 1<=len(children)<=MAX_CHILDREN:
        raise ValueError("bounded child scope required")
    receipt._separate(path,context["sources"])
    paths=[path]
    pins=set()
    partitions,registered,missing,used,upstream=set(),set(),set(),set(),set()
    common,local=(set(),set(),set()),(set(),set(),set())
    summaries=[]
    for child in children:
        if (type(child) is not dict or set(child)!=FIELDS or not remote._hex(child["pin"])
                or child["pin"] in pins):
            raise ValueError("invalid or duplicate child")
        for p in [child["path"]]+[v["path"] for v in child["views"]]:
            receipt._separate(p,context["sources"])
            for other in paths:
                evidence._separate(p,other)
            paths.append(p)
        c,ctx=_capture(child,context)
        ss={v["shard"] for v in c["manifest"]["shards"]}
        a,b=set(c["registered_addresses"]),set(c["missing_addresses"])
        if (partitions&ss or (registered|missing)&(a|b) or a&b
                or used&ctx["used"] or used&ctx["upstream"] or upstream&ctx["used"]
                or shards._overlap(local,ctx["local"]) or shards._overlap(local,ctx["common"])
                or shards._overlap(common,ctx["local"])):
            raise ValueError("overlapping child coverage, challenges or roles")
        partitions.update(ss)
        registered.update(a)
        missing.update(b)
        used.update(ctx["used"])
        upstream.update(ctx["upstream"])
        common=shards._merge(common,ctx["common"])
        local=shards._merge(local,ctx["local"])
        pins.add(child["pin"])
        summaries.append({"reconciliation_sha256":child["pin"],"manifest_sha256":c["manifest_sha256"],
                          "shards":sorted(ss),"registered_count":len(a),"missing_count":len(b)})
    roles=shards._merge(common,local)
    if (not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin
            or shards._overlap(shards._roster_sets(witnesses),roles)
            or not remote._hex(nonce) or nonce in used|upstream):
        raise ValueError("independent aggregation quorum required")
    ordered=sorted(pins)
    claim={"schema_version":"9.8.0","continuity_head_sha256":context["head"],
           "continuity_event_count":context["count"],"sender_roster_sha256":context["sender_pin"],
           "federation_roster_sha256":context["witness_pin"],"continuity_roster_sha256":context["overseer_pin"],
           "children":sorted(summaries,key=lambda s:s["reconciliation_sha256"]),
           "merkle_root_sha256":merkle_root(ordered),"leaf_count":len(ordered),
           "covered_shards":sorted(partitions),"registered_addresses":sorted(registered),
           "missing_addresses":sorted(missing),"consumed_challenges_sha256":hashlib.sha256(
               registry._canonical(sorted(used))).hexdigest(),"aggregation_roster_sha256":witness_pin,
           "challenge_sha256":nonce,"selected_directory_complete":not missing,
           "global_distribution_complete":False,"authorization_granted":False,"quarantine_required":True}
    if include_context:
        return claim,roles,{"common":common,"local":local,"used":used,"upstream":upstream}
    return claim,roles


def prepare_aggregation(path,children,context,witnesses,witness_pin,nonce):
    try:
        children,context,witnesses=copy.deepcopy((children,context,witnesses))
        c,_=_proposal(path,children,context,witnesses,witness_pin,nonce)
        return _deny("aggregation prepared hold",aggregation_prepared=True,claim=c)
    except ERRORS:
        return _deny("aggregation preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"federation_aggregation":TABLE}
    expected.update({"aggregation_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("aggregation schema mismatch")


def _result(c,digest,**fields):
    return _deny("aggregation verified hold",aggregation_valid=True,aggregation_sha256=digest,
                 merkle_root_sha256=c["merkle_root_sha256"],covered_shards=c["covered_shards"],
                 selected_directory_complete=c["selected_directory_complete"],
                 federation_conflict_frozen=True,handoff_quarantine_active=True,**fields)


def record_aggregation(path,children,context,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        children,context,witnesses,signatures=copy.deepcopy((children,context,witnesses,signatures))
        c,roles=_proposal(path,children,context,witnesses,witness_pin,nonce)
        evidence._quorum(witnesses,signatures,CLAIM_DOMAIN,registry._canonical(c),roles[1],roles[2])
        raw=registry._canonical({"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("aggregation capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("aggregation already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO federation_aggregation VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _result(c,digest,aggregation_recorded=True)
    except ERRORS:
        return _deny("aggregation commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_aggregation(path,expected_aggregation_pin,children,context,witnesses,witness_pin,nonce):
    conn=None
    try:
        children,context,witnesses=copy.deepcopy((children,context,witnesses))
        c,roles=_proposal(path,children,context,witnesses,witness_pin,nonce)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=262144 THEN raw ELSE NULL END,digest "
                          "FROM federation_aggregation LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid aggregation row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_aggregation_pin) or digest!=expected_aggregation_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent aggregation pin mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(c)):
            raise ValueError("aggregation claim mismatch")
        evidence._quorum(witnesses,e["signatures"],CLAIM_DOMAIN,registry._canonical(c),roles[1],roles[2])
        return _result(c,digest)
    except ERRORS:
        return _deny("aggregation audit denied")
    finally:
        if conn is not None:
            conn.close()
