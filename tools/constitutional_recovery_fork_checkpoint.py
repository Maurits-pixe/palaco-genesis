#!/usr/bin/env python3
"""v10.9 independently witnessed comparison of two pinned recovery histories."""
import copy
import hashlib
import importlib.util
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("recovery_v108",
    Path(__file__).with_name("constitutional_recovery_ledger.py"))
ledger=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ledger)
succession,vault=ledger.succession,ledger.vault
ERRORS=ledger.ERRORS
hex64=vault.hex64
DOMAIN=b"PALACO-RECOVERY-FORK-CHECKPOINT-V10.9\0"
CLAIM_DOMAIN=b"PALACO-RECOVERY-FORK-WITNESS-V10.9\0"
MAX_BYTES=131072
FIELDS={"path","head","count","views"}
TABLE="CREATE TABLE recovery_fork_checkpoint(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER fork_no_"+op.lower()+" BEFORE "+op+
        " ON recovery_fork_checkpoint BEGIN SELECT RAISE(ABORT, 'sealed recovery checkpoint'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {"schema_version":"10.9.0","checkpoint_prepared":False,"checkpoint_recorded":False,
            "checkpoint_valid":False,"historical_fork_detected":False,"cross_branch_replay_detected":False,
            "conflict_quarantine_required":True,"operational_quarantine_enforced":False,
            "external_independence_proven":False,"global_consensus_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _separate(path,views,prior):
    if type(views) is not list or len(views)!=2:
        raise ValueError("two histories required")
    files=[path]
    archives=list(prior["views"])
    for v in views:
        if type(v) is not dict or set(v)!=FIELDS or type(v["path"]) is not str:
            raise ValueError("invalid branch descriptor")
        files.append(v["path"])
        if type(v["views"]) is not list or len(v["views"])>ledger.MAX_EVENTS:
            raise ValueError("invalid branch sources")
        archives.extend(v["views"])
    for i,p in enumerate(files):
        if Path(p).is_symlink():
            raise ValueError("symlink checkpoint or ledger")
        ledger._separate(p,archives)
        for q in files[:i]:
            a,b=Path(p).resolve(),Path(q).resolve()
            if a==b or (a.exists() and b.exists() and a.samefile(b)):
                raise ValueError("aliased ledger or checkpoint")


def _capture(view,prior,recovery,recovery_pin,policy_pin):
    if type(view["count"]) is not int or not 1<=view["count"]<=ledger.MAX_EVENTS:
        raise ValueError("nonempty pinned branch required")
    paths,inodes=set(),set()
    before=succession.history._check_path(view["path"],paths,inodes)
    s=ledger._origin(prior,recovery,recovery_pin,policy_pin)
    conn=ledger._open(view["path"],False,False)
    try:
        ledger._scan(conn,s,view["head"],view["count"],view["views"],recovery)
        succession._audit(s["views"],s["rows"])
        rows=conn.execute("SELECT seq,digest,CASE WHEN length(raw)<=? THEN raw ELSE NULL END "
                          "FROM recovery_events ORDER BY seq LIMIT 9",(ledger.MAX_BYTES,)).fetchall()
        if len(rows)!=view["count"]:
            raise ValueError("branch count changed")
        heads=[]
        challenges={}
        for seq,digest,raw in rows:
            e=vault.snapshot.assurance._decode(raw)
            heads.append(digest)
            for nonce in (e["nonce"],e["claim"]["next_vault"]["challenge_sha256"]):
                if nonce in challenges:
                    raise ValueError("duplicate branch challenge")
                challenges[nonce]=digest
    finally:
        conn.close()
    if succession.history._check_path(view["path"],set(),set())!=before:
        raise ValueError("branch changed during read")
    roles=succession._union(succession._union(s["retired_custody"],s["retired_reviewers"]),
                           succession._union(succession._roles(s["current"]),succession._roles(s["reviewers"])))
    roles=succession._union(roles,succession._roles(recovery))
    summary={"origin_sha256":s["origin"],"ledger_head_sha256":s["head"],"event_count":s["count"],
             "terminal_vault_sha256":s["vault_head"],"event_digests":heads,
             "retired_custody":succession._retired(s["retired_custody"]),
             "retired_reviewers":succession._retired(s["retired_reviewers"])}
    return summary,challenges,roles,s["used"],before


def _proposal(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce):
    _separate(path,views,prior)
    captures=[_capture(v,prior,recovery,recovery_pin,policy_pin) for v in views]
    for v,cap in zip(views,captures):
        if succession.history._check_path(v["path"],set(),set())!=cap[4]:
            raise ValueError("branch changed during comparison")
    a,b=sorted(captures,key=lambda x:(x[0]["event_count"],x[0]["ledger_head_sha256"]))
    x,y=a[0],b[0]
    if x["origin_sha256"]!=y["origin_sha256"]:
        raise ValueError("different independently verified origins")
    common=0
    for i,j in zip(x["event_digests"],y["event_digests"]):
        if i!=j:
            break
        common+=1
    fork=common<min(x["event_count"],y["event_count"])
    replay=sorted(k for k in a[1].keys()&b[1].keys() if a[1][k]!=b[1][k])
    roles=succession._union(a[2],b[2])
    vault._roster(witnesses,witness_pin)
    if (succession._overlap(succession._roles(witnesses),roles)
            or not hex64(nonce) or nonce in a[3]|b[3]):
        raise ValueError("independent witness quorum required")
    relation="FORK" if fork else ("IDENTICAL" if x["event_count"]==y["event_count"] else "PREFIX")
    c={"schema_version":"10.9.0","origin_sha256":x["origin_sha256"],"policy_sha256":policy_pin,
       "branches":[x,y],"common_prefix_count":common,"relation":relation,
       "historical_fork_detected":fork,"cross_branch_replay_detected":bool(replay),
       "cross_branch_challenges":replay,"witness_roster_sha256":witness_pin,"challenge_sha256":nonce,
       "conflict_quarantine_required":True,"authorization_granted":False,"release":"HOLD"}
    return c


def prepare_checkpoint(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce):
    try:
        c=_proposal(path,*copy.deepcopy((views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce)))
        return _deny("checkpoint prepared hold",checkpoint_prepared=True,claim=c)
    except ERRORS:
        return _deny("checkpoint preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"recovery_fork_checkpoint":TABLE}
    expected.update({"fork_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("checkpoint schema mismatch")


def _result(c,digest,**fields):
    return _deny("recovery comparison verified hold",checkpoint_valid=True,checkpoint_sha256=digest,
                 relation=c["relation"],common_prefix_count=c["common_prefix_count"],
                 historical_fork_detected=c["historical_fork_detected"],
                 cross_branch_replay_detected=c["cross_branch_replay_detected"],**fields)


def record_checkpoint(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce,signatures):
    conn=None
    try:
        views,prior,recovery,witnesses,signatures=copy.deepcopy((views,prior,recovery,witnesses,signatures))
        c=_proposal(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce)
        succession._signatures(witnesses,signatures,CLAIM_DOMAIN,c)
        raw=vault._canonical({"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("checkpoint capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        if Path(path).exists() and Path(path).stat().st_nlink!=1:
            raise ValueError("hardlinked checkpoint")
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("checkpoint already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO recovery_fork_checkpoint VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _result(c,digest,checkpoint_recorded=True)
    except ERRORS:
        return _deny("checkpoint commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_checkpoint(path,expected_checkpoint_pin,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce):
    conn=None
    try:
        views,prior,recovery,witnesses=copy.deepcopy((views,prior,recovery,witnesses))
        c=_proposal(path,views,prior,recovery,recovery_pin,policy_pin,witnesses,witness_pin,nonce)
        if not hex64(expected_checkpoint_pin):
            raise ValueError("independent checkpoint anchor required")
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=? THEN raw ELSE NULL END,digest "
                          "FROM recovery_fork_checkpoint LIMIT 2",(MAX_BYTES,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid sealed checkpoint")
        _,raw,digest=rows[0]
        if digest!=expected_checkpoint_pin or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest:
            raise ValueError("checkpoint anchor mismatch")
        e=vault.snapshot.assurance._decode(raw)
        if (type(e) is not dict or set(e)!={"claim","signatures"} or vault._canonical(e)!=raw
                or vault._canonical(e["claim"])!=vault._canonical(c)):
            raise ValueError("checkpoint claim mismatch")
        succession._signatures(witnesses,e["signatures"],CLAIM_DOMAIN,c)
        return _result(c,digest)
    except ERRORS:
        return _deny("checkpoint audit denied")
    finally:
        if conn is not None:
            conn.close()
