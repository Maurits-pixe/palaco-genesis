#!/usr/bin/env python3
"""v9.7 bounded offline reconciliation of deterministically partitioned receipts."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("registry_v96",
    Path(__file__).with_name("rfc3161_federation_receipt_registry.py"))
local=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(local)
receipt,remote,registry,evidence=local.receipt,local.remote,local.registry,local.evidence
ERRORS=local.ERRORS
DOMAIN=b"PALACO-FEDERATION-SHARD-RECONCILIATION-V9.7\x00"
MANIFEST_DOMAIN=b"PALACO-FEDERATION-SHARD-MANIFEST-V9.7\x00"
ROSTER_DOMAIN=b"PALACO-FEDERATION-RECONCILIATION-WITNESSES-V9.7\x00"
CLAIM_DOMAIN=b"PALACO-FEDERATION-RECONCILIATION-CLAIM-V9.7\x00"
MAX_SHARDS,MAX_BYTES=8,131072
SHARD_SIZE,ADDRESS_COUNT=16,22220
SHARD_COUNT=(ADDRESS_COUNT+SHARD_SIZE-1)//SHARD_SIZE
FIELDS={"shard","path","head","count","directory","directory_pin","registrars","registrar_pin"}
TABLE="CREATE TABLE shard_reconciliation(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER reconciliation_no_"+op.lower()+" BEFORE "+op+
        " ON shard_reconciliation BEGIN SELECT RAISE(ABORT, 'sealed reconciliation'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**local._deny(reason),"reconciliation_prepared":False,
            "reconciliation_recorded":False,"reconciliation_valid":False,
            "selected_directory_complete":False,"global_distribution_complete":False,**fields}


def shard_for(recipient):
    receipt._address(recipient)
    ordinal=(recipient["mundo"]-1)*5+recipient["citadel"]-1
    return ordinal//SHARD_SIZE+1


def _roster_sets(roster):
    i,k,o=receipt.rotation._roster(roster)
    return i|set(roster["revoked"]),k,o


def _merge(a,b):
    return tuple(x|y for x,y in zip(a,b))


def _overlap(a,b):
    return any(x&y for x,y in zip(a,b))


def _manifest(views,context):
    if (type(views) is not list or not 1<=len(views)<=MAX_SHARDS
            or type(context) is not dict or set(context)!=local.FIELDS
            or type(context["count"]) is not int or not 1<=context["count"]<=receipt.continuity.MAX_EVENTS
            or not remote._hex(context["head"])):
        raise ValueError("invalid bounded reconciliation scope")
    items=[]
    seen=set()
    for v in views:
        if (type(v) is not dict or set(v)!=FIELDS or type(v["shard"]) is not int
                or not 1<=v["shard"]<=SHARD_COUNT or v["shard"] in seen
                or type(v["count"]) is not int or not 1<=v["count"]<=local.MAX_EVENTS
                or not remote._hex(v["head"])):
            raise ValueError("invalid or duplicate shard descriptor")
        local._directory(v["directory"],v["directory_pin"])
        if any(shard_for(e["recipient"])!=v["shard"] for e in v["directory"].values()):
            raise ValueError("recipient outside assigned shard")
        if (not remote._hex(v["registrar_pin"])
                or remote._digest(local.ROSTER_DOMAIN,v["registrars"])!=v["registrar_pin"]):
            raise ValueError("invalid registrar pin")
        seen.add(v["shard"])
        items.append({k:v[k] for k in ("shard","head","count","directory_pin","registrar_pin")})
    return {"schema_version":"9.7.0","continuity_head_sha256":context["head"],
            "continuity_event_count":context["count"],"sender_roster_sha256":context["sender_pin"],
            "federation_roster_sha256":context["witness_pin"],"continuity_roster_sha256":context["overseer_pin"],
            "shards":sorted(items,key=lambda v:v["shard"])}


def prepare_manifest(views,context):
    try:
        m=_manifest(copy.deepcopy(views),copy.deepcopy(context))
        return _deny("manifest prepared hold",manifest=m,manifest_sha256=remote._digest(MANIFEST_DOMAIN,m))
    except ERRORS:
        return _deny("manifest denied")


def _capture(v,context):
    p=v["path"]
    receipt._separate(p,context["sources"])
    conn=local._open(p,False)
    try:
        addresses,used=local._scan(conn,p,v["head"],v["count"],context,v["directory"],
                                    v["directory_pin"],v["registrars"],v["registrar_pin"])
        row=conn.execute("SELECT CASE WHEN length(raw)<=688128 THEN raw ELSE NULL END "
                         "FROM federation_receipt_registry WHERE seq=1").fetchone()
        if row is None or type(row[0]) is not bytes:
            raise ValueError("missing first registry event")
        e=json.loads(row[0])["receipt"]
        a=e["claim"]["recipient"]
        receivers=v["directory"][local._address(a)]["roster"]
        # The first verified receipt binds the fixed source snapshot for the shard.
        # Extract common upstream roles, excluding its own recipient.
        _,s=receipt._verify_package(e["package"],p,context["head"],context["count"],
            context["sources"],context["witnesses"],context["witness_pin"],
            context["overseers"],context["overseer_pin"],a,context["senders"],
            context["sender_pin"],receivers,remote._digest(receipt.RECEIVER_DOMAIN,receivers))
        common=tuple(x-y for x,y in zip((s["ids"],s["keys"],s["orgs"]),_roster_sets(receivers)))
        upstream=s["upstream"]|s["checkpoint_nonces"]|s["continuity_nonces"]
        roles=local._directory(v["directory"],v["directory_pin"])
        registrar=_roster_sets(v["registrars"])
        if _overlap(roles,registrar):
            raise ValueError("recipient and registrar overlap")
        roles=_merge(roles,registrar)
        if _overlap(roles,common):
            raise ValueError("local and upstream roles overlap")
        return addresses,used,upstream,common,roles
    finally:
        conn.close()


def _proposal(path,views,context,manifest_pin,witnesses,witness_pin,nonce,*,include_context=False):
    m=_manifest(views,context)
    if not remote._hex(manifest_pin) or remote._digest(MANIFEST_DOMAIN,m)!=manifest_pin:
        raise ValueError("independent manifest mismatch")
    receipt._separate(path,context["sources"])
    paths=[]
    addresses,expected,used,upstream=set(),set(),set(),set()
    common,roles=(set(),set(),set()),(set(),set(),set())
    for v in sorted(views,key=lambda x:x["shard"]):
        evidence._separate(path,v["path"])
        for previous in paths:
            evidence._separate(previous,v["path"])
        paths.append(v["path"])
        a,u,up,c,l=_capture(v,context)
        if (addresses&a or used&u or used&up or upstream&u
                or _overlap(roles,l) or _overlap(roles,c) or _overlap(common,l)):
            raise ValueError("cross-shard replay or role collision")
        addresses.update(a)
        expected.update(v["directory"])
        used.update(u)
        upstream.update(up)
        common=_merge(common,c)
        roles=_merge(roles,l)
    if not addresses<=expected:
        raise ValueError("unexpected registered recipient")
    all_roles=_merge(common,roles)
    wi=_roster_sets(witnesses)
    if (not remote._hex(witness_pin) or remote._digest(ROSTER_DOMAIN,witnesses)!=witness_pin
            or _overlap(wi,all_roles) or not remote._hex(nonce) or nonce in used|upstream):
        raise ValueError("independent reconciliation quorum required")
    c={"schema_version":"9.7.0","manifest_sha256":manifest_pin,"manifest":m,
       "reconciliation_roster_sha256":witness_pin,"challenge_sha256":nonce,
       "registered_addresses":sorted(addresses),"missing_addresses":sorted(expected-addresses),
       "consumed_challenges_sha256":hashlib.sha256(registry._canonical(sorted(used))).hexdigest(),
       "selected_directory_complete":addresses==expected,"global_distribution_complete":False,
       "authorization_granted":False,"quarantine_required":True}
    if include_context:
        return c,all_roles,{"common":common,"local":roles,"used":used,"upstream":upstream}
    return c,all_roles


def prepare_reconciliation(path,views,context,manifest_pin,witnesses,witness_pin,nonce):
    try:
        views,context,witnesses=copy.deepcopy((views,context,witnesses))
        c,_=_proposal(path,views,context,manifest_pin,witnesses,witness_pin,nonce)
        return _deny("reconciliation prepared hold",reconciliation_prepared=True,claim=c)
    except ERRORS:
        return _deny("reconciliation preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"shard_reconciliation":TABLE}
    expected.update({"reconciliation_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("reconciliation schema mismatch")


def record_reconciliation(path,views,context,manifest_pin,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        views,context,witnesses,signatures=copy.deepcopy((views,context,witnesses,signatures))
        c,roles=_proposal(path,views,context,manifest_pin,witnesses,witness_pin,nonce)
        evidence._quorum(witnesses,signatures,CLAIM_DOMAIN,registry._canonical(c),roles[1],roles[2])
        raw=registry._canonical({"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("reconciliation capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("reconciliation already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO shard_reconciliation VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _result(c,digest,reconciliation_recorded=True)
    except ERRORS:
        return _deny("reconciliation commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def _result(c,digest,**fields):
    return _deny("reconciliation verified hold",reconciliation_valid=True,
                 reconciliation_sha256=digest,selected_directory_complete=c["selected_directory_complete"],
                 registered_addresses=c["registered_addresses"],missing_addresses=c["missing_addresses"],
                 federation_conflict_frozen=True,handoff_quarantine_active=True,**fields)


def audit_reconciliation(path,expected_reconciliation_pin,views,context,manifest_pin,witnesses,witness_pin,nonce):
    conn=None
    try:
        views,context,witnesses=copy.deepcopy((views,context,witnesses))
        c,roles=_proposal(path,views,context,manifest_pin,witnesses,witness_pin,nonce)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=131072 THEN raw ELSE NULL END,digest "
                          "FROM shard_reconciliation LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid reconciliation row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_reconciliation_pin) or digest!=expected_reconciliation_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent reconciliation pin mismatch")
        e=json.loads(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or registry._canonical(e)!=raw
                or registry._canonical(e["claim"])!=registry._canonical(c)):
            raise ValueError("reconciliation claim mismatch")
        evidence._quorum(witnesses,e["signatures"],CLAIM_DOMAIN,registry._canonical(c),roles[1],roles[2])
        return _result(c,digest)
    except ERRORS:
        return _deny("reconciliation audit denied")
    finally:
        if conn is not None:
            conn.close()
