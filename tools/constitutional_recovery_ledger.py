#!/usr/bin/env python3
"""v10.8 durable multi-step recovery history, pinned and HOLD only."""
import copy
import hashlib
import importlib.util
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("handoff_v107",
    Path(__file__).with_name("constitutional_emergency_custody_handoff.py"))
handoff=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(handoff)
succession,vault=handoff.succession,handoff.vault
ERRORS=vault.ERRORS
hex64=vault.hex64
DOMAIN=b"PALACO-RECOVERY-LEDGER-V10.8\0"
ORIGIN_DOMAIN=b"PALACO-RECOVERY-ORIGIN-V10.8\0"
CLAIM_DOMAIN=b"PALACO-RECOVERY-TRANSITION-V10.8\0"
MAX_EVENTS=8
MAX_BYTES=131072
TABLE="CREATE TABLE recovery_events(seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 8), previous TEXT NOT NULL, raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER recovery_no_"+op.lower()+" BEFORE "+op+
        " ON recovery_events BEGIN SELECT RAISE(ABORT, 'sealed recovery event'); END"
        for op in ("UPDATE","DELETE")}


def _deny(reason,**fields):
    return {"schema_version":"10.8.0","recovery_prepared":False,"recovery_recorded":False,
            "recovery_history_valid":False,"external_independence_proven":False,
            "prior_policy_publication_proven":False,"key_loss_proven":False,
            "global_freshness_proven":False,"operational_revocation_enforced":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _origin(prior,recovery,recovery_pin,policy_pin):
    if type(prior) is not dict or set(prior)!=handoff.HISTORY_FIELDS:
        raise ValueError("invalid origin")
    vault._roster(recovery,recovery_pin)
    if not hex64(policy_pin) or handoff.policy_digest(prior["initial_pin"],recovery_pin)!=policy_pin:
        raise ValueError("independent policy mismatch")
    if succession.audit_succession(**prior).get("succession_valid") is not True:
        raise ValueError("origin audit denied")
    p,rows,current,retired,used=succession._walk(
        prior["views"],prior["transitions"],prior["initial"],prior["initial_pin"],
        prior["reviewers"],prior["reviewer_pin"],prior["nonce"],prior["expected_count"],prior["expected_head"])
    reviewers=prior["reviewers"]
    active=succession._union(succession._roles(current),succession._roles(reviewers))
    if succession._overlap(succession._roles(recovery),succession._union(active,retired)):
        raise ValueError("recovery roles overlap origin")
    origin=vault._digest(ORIGIN_DOMAIN,{"plan_sha256":prior["plan_pin"],
                "review_sha256":prior["expected_review_pin"],"transition_sha256":prior["expected_transition_head"],
                "policy_sha256":policy_pin,"vault_sha256":prior["expected_head"],
                "generation":prior["expected_count"]})
    return {"origin":origin,"head":origin,"count":0,"current":current,"reviewers":reviewers,
            "retired_custody":retired,"retired_reviewers":succession._empty_roles(),"used":used,
            "seen":{vault.GENESIS,*[v["seal"] for v in prior["views"]]},
            "vault_head":prior["expected_head"],"generation":prior["expected_count"],
            "views":list(prior["views"]),"rows":rows,"policy_pin":policy_pin,"recovery_pin":recovery_pin}


def prepare_origin(prior,recovery,recovery_pin,policy_pin):
    try:
        s=_origin(*copy.deepcopy((prior,recovery,recovery_pin,policy_pin)))
        return _deny("origin verified hold",origin_sha256=s["origin"],ledger_head_sha256=s["head"],event_count=0)
    except ERRORS:
        return _deny("origin denied")


def _propose(s,view,mode,new,recovery,nonce,incident):
    if (mode not in handoff.MODES or s["count"]>=MAX_EVENTS
            or type(view) is not dict or set(view)!=succession.history.FIELDS
            or any(not hex64(view[k]) for k in ("seal","manifest_pin","root_pin","nonce"))
            or any(type(view[k]) is not str or not view[k] for k in ("primary","replica"))
            or view["seal"] in s["seen"] or not hex64(nonce) or nonce in s["used"]
            or view["nonce"] in s["used"]|{nonce} or not hex64(incident)):
        raise ValueError("invalid or reused transition")
    c,r,e,n=map(succession._roles,(s["current"],s["reviewers"],recovery,new))
    past=succession._union(s["retired_custody"],s["retired_reviewers"])
    reserved=succession._union(succession._union(succession._union(c,r),e),past)
    if succession._overlap(n,reserved):
        raise ValueError("successor overlaps historical roles")
    rc,rr=s["retired_custody"],s["retired_reviewers"]
    if mode=="EMERGENCY_CUSTODY":
        current,reviewers=new,s["reviewers"]
        rc=succession._union(rc,c)
        groups={"recovery":recovery,"current_reviewers":s["reviewers"],"new_custodians":new}
    else:
        current,reviewers=s["current"],new
        rr=succession._union(rr,r)
        groups={"current_custodians":s["current"],"old_reviewers":s["reviewers"],"new_reviewers":new}
    row={"generation":s["generation"]+1,"previous_vault_sha256":s["vault_head"],
         "vault_sha256":view["seal"],"manifest_sha256":view["manifest_pin"],
         "root_sha256":view["root_pin"],"challenge_sha256":view["nonce"],
         "custody_roster_sha256":succession._pin(current)}
    claim={"schema_version":"10.8.0","origin_sha256":s["origin"],
           "policy_sha256":s["policy_pin"],"recovery_roster_sha256":s["recovery_pin"],
           "previous_ledger_sha256":s["head"],"previous_event_count":s["count"],"mode":mode,
           "next_vault":row,"old_custody_roster_sha256":succession._pin(s["current"]),
           "old_review_roster_sha256":succession._pin(s["reviewers"]),
           "next_custody_roster_sha256":succession._pin(current),
           "next_review_roster_sha256":succession._pin(reviewers),
           "retired_custody":succession._retired(rc),"retired_reviewers":succession._retired(rr),
           "incident_evidence_sha256":incident,"challenge_sha256":nonce,
           "authorization_granted":False,"release":"HOLD"}
    return claim,groups,current,reviewers,rc,rr,row


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(4,"big")+raw).hexdigest()


def _apply(s,event,view,recovery,raw):
    if type(event) is not dict or set(event)!={"mode","new_roster","nonce","incident","claim","signatures"}:
        raise ValueError("unexpected event shape")
    c,groups,current,reviewers,rc,rr,row=_propose(s,view,event["mode"],event["new_roster"],
                                                recovery,event["nonce"],event["incident"])
    if vault._canonical(c)!=vault._canonical(event["claim"]):
        raise ValueError("claim mismatch")
    sig=event["signatures"]
    if type(sig) is not dict or set(sig)!=set(groups):
        raise ValueError("signature group mismatch")
    for group,roster in groups.items():
        succession._signatures(roster,sig[group],CLAIM_DOMAIN,c)
    head=_hash(s["head"],s["count"]+1,raw)
    s.update(head=head,count=s["count"]+1,current=current,reviewers=reviewers,
             retired_custody=rc,retired_reviewers=rr,generation=row["generation"],vault_head=view["seal"])
    s["used"].update((event["nonce"],view["nonce"]))
    s["seen"].add(view["seal"])
    s["views"].append(view)
    s["rows"].append((row,current))


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"recovery_events":TABLE}
    expected.update({"recovery_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("recovery schema mismatch")


def _empty(conn):
    return conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is None


def _open(path,write,genesis):
    p=Path(path)
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink!=1)):
        raise ValueError("unexpected ledger file")
    if not write and not p.exists() and genesis:
        return None
    conn=sqlite3.connect(path if write else p.resolve().as_uri()+"?mode=ro",uri=not write,
                         isolation_level=None,timeout=5)
    try:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            if _empty(conn) and genesis:
                conn.execute(TABLE)
                for sql in FENCES.values():
                    conn.execute(sql)
        else:
            conn.execute("BEGIN")
            if _empty(conn) and genesis:
                return conn
        _schema(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def _separate(path,views):
    p=Path(path).resolve()
    for v in views:
        for k in ("primary","replica"):
            q=Path(v[k]).resolve()
            if p==q or (p.exists() and q.exists() and p.samefile(q)):
                raise ValueError("ledger aliases archive")


def _scan(conn,s,head,count,views,recovery):
    if (type(count) is not int or not 0<=count<=MAX_EVENTS or not hex64(head)
            or type(views) is not list or len(views)!=count):
        raise ValueError("invalid independent history scope")
    if conn is not None and not _empty(conn):
        _schema(conn)
        rows=conn.execute("SELECT seq,previous,CASE WHEN length(raw)<=? THEN raw ELSE NULL END,digest "
                          "FROM recovery_events ORDER BY seq LIMIT 9",(MAX_BYTES,)).fetchall()
    else:
        rows=[]
    if len(rows)!=count:
        raise ValueError("ledger count mismatch")
    for (seq,previous,raw,digest),view in zip(rows,views):
        if (seq!=s["count"]+1 or previous!=s["head"] or type(raw) is not bytes
                or digest!=_hash(previous,seq,raw)):
            raise ValueError("ledger continuity mismatch")
        e=vault.snapshot.assurance._decode(raw)
        if vault._canonical(e)!=raw:
            raise ValueError("noncanonical event")
        _apply(s,e,view,recovery,raw)
    if s["head"]!=head:
        raise ValueError("independent terminal ledger mismatch")
    return s


def _result(s,**fields):
    return _deny("recovery history verified hold",recovery_history_valid=True,ledger_head_sha256=s["head"],
                 event_count=s["count"],generation=s["generation"],terminal_vault_sha256=s["vault_head"],
                 current_custody_roster_sha256=succession._pin(s["current"]),
                 current_review_roster_sha256=succession._pin(s["reviewers"]),
                 retired_custody=succession._retired(s["retired_custody"]),
                 retired_reviewers=succession._retired(s["retired_reviewers"]),**fields)


def _operate(path,head,count,prior,recovery,recovery_pin,policy_pin,views,mode=None,new_roster=None,
             next_view=None,nonce=None,incident=None,signatures=None,operation="audit"):
    conn=None
    try:
        prior,recovery,views,new_roster,next_view,signatures=copy.deepcopy(
            (prior,recovery,views,new_roster,next_view,signatures))
        s=_origin(prior,recovery,recovery_pin,policy_pin)
        if type(count) is not int or not 0<=count<=MAX_EVENTS or type(views) is not list or len(views)!=count:
            raise ValueError("invalid history count")
        extra=[] if operation=="audit" else [next_view]
        _separate(path,prior["views"]+views+extra)
        genesis=count==0 and head==s["origin"]
        conn=_open(path,operation=="record",genesis)
        _scan(conn,s,head,count,views,recovery)
        if operation=="audit":
            succession._audit(s["views"],s["rows"])
            return _result(s)
        c,groups,*_= _propose(s,next_view,mode,new_roster,recovery,nonce,incident)
        if operation=="prepare":
            succession._audit(s["views"]+[next_view],s["rows"]+[(c["next_vault"],
                              new_roster if mode=="EMERGENCY_CUSTODY" else s["current"])])
            return _deny("recovery prepared hold",recovery_prepared=True,claim=c,required_signature_groups=sorted(groups))
        event={"mode":mode,"new_roster":new_roster,"nonce":nonce,"incident":incident,"claim":c,"signatures":signatures}
        raw=vault._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("event capacity")
        _apply(s,event,next_view,recovery,raw)
        succession._audit(s["views"],s["rows"])
        conn.execute("INSERT INTO recovery_events VALUES (?,?,?,?)",(s["count"],head,raw,s["head"]))
        conn.execute("COMMIT")
        return _result(s,recovery_recorded=True)
    except ERRORS:
        return _deny("recovery operation denied or commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def prepare_recovery(path,head,count,prior,recovery,recovery_pin,policy_pin,views,mode,new_roster,next_view,nonce,incident):
    return _operate(path,head,count,prior,recovery,recovery_pin,policy_pin,views,mode,new_roster,
                    next_view,nonce,incident,operation="prepare")


def record_recovery(path,head,count,prior,recovery,recovery_pin,policy_pin,views,mode,new_roster,next_view,nonce,incident,signatures):
    return _operate(path,head,count,prior,recovery,recovery_pin,policy_pin,views,mode,new_roster,
                    next_view,nonce,incident,signatures,operation="record")


def audit_recovery(path,head,count,prior,recovery,recovery_pin,policy_pin,views):
    return _operate(path,head,count,prior,recovery,recovery_pin,policy_pin,views)
