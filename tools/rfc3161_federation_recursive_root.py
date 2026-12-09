#!/usr/bin/env python3
"""v9.9 bounded recursive offline evidence root; no operational activation."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("aggregate_v98",
    Path(__file__).with_name("rfc3161_federation_merkle_aggregation.py"))
aggregate=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(aggregate)
shards,receipt,remote,registry,evidence=aggregate.shards,aggregate.receipt,aggregate.remote,aggregate.registry,aggregate.evidence
ERRORS=aggregate.ERRORS
DOMAIN=b"PALACO-RECURSIVE-EVIDENCE-ROOT-V9.9\x00"
ROSTER_DOMAIN=b"PALACO-RECURSIVE-ROOT-WITNESSES-V9.9\x00"
CLAIM_DOMAIN=b"PALACO-RECURSIVE-ROOT-CLAIM-V9.9\x00"
MAX_DEPTH,MAX_NODES,MAX_BYTES=3,585,1048576
BASE_FIELDS={"kind","path","pin","children","witnesses","witness_pin","nonce"}
TABLE="CREATE TABLE recursive_evidence_root(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER recursive_root_no_"+op.lower()+" BEFORE "+op+
        " ON recursive_evidence_root BEGIN SELECT RAISE(ABORT, 'sealed recursive root'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**aggregate._deny(reason),"recursive_root_prepared":False,"recursive_root_recorded":False,
            "recursive_root_valid":False,"namespace_coverage_complete":False,
            "full_namespace_receipts_verified":False,**fields}


def _read(path,pin,claim,roles,witnesses,domain,claim_domain,table,schema,limit):
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
    try:
        conn.execute("BEGIN")
        schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=? THEN raw ELSE NULL END,digest FROM "+table+" LIMIT 2",(limit,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid sealed node")
        _,raw,digest=rows[0]
        if not remote._hex(pin) or digest!=pin or hashlib.sha256(domain+raw).hexdigest()!=pin:
            raise ValueError("independent node anchor mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(claim)):
            raise ValueError("node claim mismatch")
        evidence._quorum(witnesses,e["signatures"],claim_domain,registry._canonical(claim),roles[1],roles[2])
    finally:
        conn.close()


def _visit_path(path,context,budget):
    # Reject aliases and repeated node/source files within the entire proof.
    receipt._separate(path,context["sources"])
    resolved=Path(path).resolve()
    if resolved in budget["paths"]:
        raise ValueError("repeated proof path")
    if resolved.exists():
        st=resolved.stat()
        ident=(st.st_dev,st.st_ino)
        if ident in budget["inodes"]:
            raise ValueError("aliased proof path")
        budget["inodes"].add(ident)
    budget["paths"].add(resolved)


def _new_budget(path,context):
    b={"paths":set(),"inodes":set(),"pins":set(),"nodes":0,"shards":0}
    _visit_path(path,context,b)
    return b


def _capture(child,context,depth,budget):
    if (depth>MAX_DEPTH or type(child) is not dict or set(child)!=BASE_FIELDS
            or child["kind"] not in ("aggregate","recursive") or not remote._hex(child["pin"])
            or child["pin"] in budget["pins"]):
        raise ValueError("invalid recursive node or repeated digest")
    budget["nodes"]+=1
    if budget["nodes"]>MAX_NODES:
        raise ValueError("recursive node budget")
    budget["pins"].add(child["pin"])
    p=child["path"]
    _visit_path(p,context,budget)
    if child["kind"]=="aggregate":
        cc=child["children"]
        if type(cc) is not list or not 1<=len(cc)<=aggregate.MAX_CHILDREN:
            raise ValueError("invalid aggregate children")
        for v in cc:
            _visit_path(v["path"],context,budget)
            if type(v["views"]) is not list or not 1<=len(v["views"])<=shards.MAX_SHARDS:
                raise ValueError("invalid shard scope")
            for view in v["views"]:
                _visit_path(view["path"],context,budget)
                budget["shards"]+=1
                if budget["shards"]>shards.SHARD_COUNT:
                    raise ValueError("shard budget")
        c,roles,ctx=aggregate._proposal(p,cc,context,child["witnesses"],child["witness_pin"],
                                       child["nonce"],include_context=True)
        _read(p,child["pin"],c,roles,child["witnesses"],aggregate.DOMAIN,aggregate.CLAIM_DOMAIN,
              "federation_aggregation",aggregate._schema,aggregate.MAX_BYTES)
    else:
        c,roles,ctx=_proposal(child["children"],context,child["witnesses"],child["witness_pin"],
                              child["nonce"],depth,budget)
        _read(p,child["pin"],c,roles,child["witnesses"],DOMAIN,CLAIM_DOMAIN,
              "recursive_evidence_root",_schema,MAX_BYTES)
    ctx["local"]=shards._merge(ctx["local"],shards._roster_sets(child["witnesses"]))
    ctx["used"].add(child["nonce"])
    return c,ctx


def _namespace():
    return {str(m)+":"+str(c) for m in range(1,4445) for c in range(1,6)}


def _proposal(children,context,witnesses,witness_pin,nonce,depth,budget):
    if type(children) is not list or not 1<=len(children)<=8:
        raise ValueError("bounded recursive fanout required")
    if type(context) is not dict or set(context)!=shards.local.FIELDS:
        raise ValueError("invalid common source policy")
    parts,registered,missing,used,upstream=set(),set(),set(),set(),set()
    common,local=(set(),set(),set()),(set(),set(),set())
    summaries=[]
    for child in children:
        c,ctx=_capture(child,context,depth+1,budget)
        ss=set(c["covered_shards"])
        a,b=set(c["registered_addresses"]),set(c["missing_addresses"])
        if (parts&ss or (registered|missing)&(a|b) or a&b
                or used&ctx["used"] or used&ctx["upstream"] or upstream&ctx["used"]
                or shards._overlap(local,ctx["local"]) or shards._overlap(local,ctx["common"])
                or shards._overlap(common,ctx["local"])):
            raise ValueError("cross-node overlap or replay")
        parts.update(ss)
        registered.update(a)
        missing.update(b)
        used.update(ctx["used"])
        upstream.update(ctx["upstream"])
        common=shards._merge(common,ctx["common"])
        local=shards._merge(local,ctx["local"])
        summaries.append({"kind":child["kind"],"sha256":child["pin"],
                          "merkle_root_sha256":c["merkle_root_sha256"],
                          "shard_count":len(ss),"registered_count":len(a),"missing_count":len(b)})
    roles=shards._merge(common,local)
    if (not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin
            or shards._overlap(shards._roster_sets(witnesses),roles)
            or not remote._hex(nonce) or nonce in used|upstream):
        raise ValueError("independent root quorum required")
    namespace=_namespace()
    if not (registered|missing)<=namespace or not parts<=set(range(1,shards.SHARD_COUNT+1)):
        raise ValueError("invalid namespace coverage")
    complete=(registered|missing)==namespace and parts==set(range(1,shards.SHARD_COUNT+1))
    ordered=sorted(summaries,key=lambda x:x["sha256"])
    claim={"schema_version":"9.9.0","continuity_head_sha256":context["head"],
           "continuity_event_count":context["count"],"sender_roster_sha256":context["sender_pin"],
           "federation_roster_sha256":context["witness_pin"],"continuity_roster_sha256":context["overseer_pin"],
           "children":ordered,"merkle_root_sha256":aggregate.merkle_root([v["sha256"] for v in ordered]),
           "covered_shards":sorted(parts),"registered_addresses":sorted(registered),"missing_addresses":sorted(missing),
           "consumed_challenges_sha256":hashlib.sha256(registry._canonical(sorted(used))).hexdigest(),
           "root_roster_sha256":witness_pin,"challenge_sha256":nonce,
           "namespace_coverage_complete":complete,
           "full_namespace_receipts_verified":complete and not missing,
           "global_distribution_complete":False,"authorization_granted":False,"quarantine_required":True}
    return claim,roles,{"common":common,"local":local,"used":used,"upstream":upstream}


def _build(path,children,context,witnesses,witness_pin,nonce):
    return _proposal(children,context,witnesses,witness_pin,nonce,0,_new_budget(path,context))


def prepare_recursive_root(path,children,context,witnesses,witness_pin,nonce):
    try:
        children,context,witnesses=copy.deepcopy((children,context,witnesses))
        c,_,_=_build(path,children,context,witnesses,witness_pin,nonce)
        return _deny("recursive root prepared hold",recursive_root_prepared=True,claim=c)
    except ERRORS:
        return _deny("recursive root preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"recursive_evidence_root":TABLE}
    expected.update({"recursive_root_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("recursive root schema mismatch")


def _result(c,digest,**fields):
    return _deny("recursive root verified hold",recursive_root_valid=True,root_sha256=digest,
                 merkle_root_sha256=c["merkle_root_sha256"],covered_shards=c["covered_shards"],
                 namespace_coverage_complete=c["namespace_coverage_complete"],
                 full_namespace_receipts_verified=c["full_namespace_receipts_verified"],
                 registered_count=len(c["registered_addresses"]),missing_count=len(c["missing_addresses"]),
                 federation_conflict_frozen=True,handoff_quarantine_active=True,**fields)


def record_recursive_root(path,children,context,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        children,context,witnesses,signatures=copy.deepcopy((children,context,witnesses,signatures))
        c,roles,_=_build(path,children,context,witnesses,witness_pin,nonce)
        evidence._quorum(witnesses,signatures,CLAIM_DOMAIN,registry._canonical(c),roles[1],roles[2])
        raw=registry._canonical({"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("root capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("root already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO recursive_evidence_root VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _result(c,digest,recursive_root_recorded=True)
    except ERRORS:
        return _deny("recursive root commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_recursive_root(path,expected_root_pin,children,context,witnesses,witness_pin,nonce):
    try:
        children,context,witnesses=copy.deepcopy((children,context,witnesses))
        c,roles,_=_build(path,children,context,witnesses,witness_pin,nonce)
        _read(path,expected_root_pin,c,roles,witnesses,DOMAIN,CLAIM_DOMAIN,
              "recursive_evidence_root",_schema,MAX_BYTES)
        return _result(c,expected_root_pin)
    except ERRORS:
        return _deny("recursive root audit denied")
