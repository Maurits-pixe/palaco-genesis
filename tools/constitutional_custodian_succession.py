#!/usr/bin/env python3
"""v10.6 historical vault replay under rotating custody rosters; HOLD only."""
import copy
import hashlib
import importlib.util
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec=importlib.util.spec_from_file_location("history_v105",
    Path(__file__).with_name("constitutional_vault_continuity.py"))
history=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(history)
vault=history.vault
ERRORS=vault.ERRORS
hex64=vault.hex64
TRANSITION_DOMAIN=b"PALACO-CUSTODY-ROTATION-V10.6\0"
TRANSITION_SEAL=b"PALACO-CUSTODY-ROTATION-SEAL-V10.6\0"
PLAN_DOMAIN=b"PALACO-CUSTODY-SUCCESSION-PLAN-V10.6\0"
REVIEW_DOMAIN=b"PALACO-CUSTODY-SUCCESSION-REVIEW-V10.6\0"
REVIEW_SEAL=b"PALACO-CUSTODY-SUCCESSION-REVIEW-SEAL-V10.6\0"
GENESIS=hashlib.sha256(TRANSITION_SEAL).hexdigest()
MAX_GENERATIONS=8
TRANSITION_FIELDS={"generation","new_roster","nonce","claim","old_signatures","new_signatures","review_signatures"}


def _deny(reason,**fields):
    return {"schema_version":"10.6.0","transition_prepared":False,"succession_prepared":False,
            "succession_valid":False,"both_copies_verified":False,
            "external_independence_proven":False,"global_freshness_proven":False,
            "operational_revocation_enforced":False,"authorization_granted":False,
            "release":"HOLD","reason":reason,**fields}


def _pin(roster):
    return vault._digest(vault.ROSTER_DOMAIN,roster)


def _roles(roster):
    vault._roster(roster,_pin(roster))
    return history._roles(roster)


def _overlap(a,b):
    return any(x&y for x,y in zip(a,b))


def _union(a,b):
    return tuple(x|y for x,y in zip(a,b))


def _retired(roles):
    return {"identities":sorted(roles[0]),"keys":sorted(roles[1]),"organizations":sorted(roles[2])}


def _empty_roles():
    return (set(),set(),set())


def _signatures(roster,signatures,domain,claim):
    keys=vault._roster(roster,_pin(roster))
    if type(signatures) is not dict or set(signatures)!=set(keys):
        raise ValueError("complete quorum required")
    raw=domain+vault._canonical(claim)
    for k,key in keys.items():
        s=signatures[k]
        if type(s) is not str or len(s)!=128 or any(c not in "0123456789abcdef" for c in s):
            raise ValueError("invalid signature encoding")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(s),raw)


def _transition(generation,previous_vault,previous_transition,old,new,reviewers,retired,nonce):
    if (type(generation) is not int or not 2<=generation<=MAX_GENERATIONS
            or not hex64(previous_vault) or previous_vault==vault.GENESIS
            or not hex64(previous_transition) or not hex64(nonce)):
        raise ValueError("invalid transition scope")
    o,n,r=_roles(old),_roles(new),_roles(reviewers)
    if _overlap(o,retired) or _overlap(r,_union(retired,o)) or _overlap(n,_union(_union(retired,o),r)):
        raise ValueError("retired or overlapping custody role")
    retired=_union(retired,o)
    claim={"schema_version":"10.6.0","effective_generation":generation,
           "previous_vault_sha256":previous_vault,"previous_transition_sha256":previous_transition,
           "old_roster_sha256":_pin(old),"new_roster_sha256":_pin(new),
           "review_roster_sha256":_pin(reviewers),"challenge_sha256":nonce,
           "retired":_retired(retired),"authorization_granted":False,"release":"HOLD"}
    return claim,retired


def _check_transition(event,generation,previous_vault,previous_transition,old,reviewers,retired,used):
    if (type(event) is not dict or set(event)!=TRANSITION_FIELDS
            or type(event["generation"]) is not int or event["generation"]!=generation
            or not hex64(event["nonce"]) or event["nonce"] in used):
        raise ValueError("invalid or reused transition")
    new=event["new_roster"]
    c,retired=_transition(generation,previous_vault,previous_transition,old,new,reviewers,retired,event["nonce"])
    if vault._canonical(c)!=vault._canonical(event["claim"]):
        raise ValueError("transition claim mismatch")
    for roster,key in ((old,"old_signatures"),(new,"new_signatures"),(reviewers,"review_signatures")):
        _signatures(roster,event[key],TRANSITION_DOMAIN,c)
    seal=vault._digest(TRANSITION_SEAL,event)
    used.add(event["nonce"])
    return new,retired,seal


def _walk(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,expected_head):
    vault._roster(initial,initial_pin)
    vault._roster(reviewers,reviewer_pin)
    if _overlap(_roles(initial),_roles(reviewers)):
        raise ValueError("initial reviewer overlap")
    if (type(views) is not list or type(expected_count) is not int
            or not 1<=expected_count<=MAX_GENERATIONS or len(views)!=expected_count
            or type(transitions) is not list or len(transitions)>expected_count-1
            or not hex64(expected_head) or not hex64(nonce)):
        raise ValueError("invalid historical scope")
    used={nonce}
    seen={vault.GENESIS}
    by_generation={}
    for e in transitions:
        if (type(e) is not dict or type(e.get("generation")) is not int
                or not 2<=e["generation"]<=expected_count or e["generation"] in by_generation):
            raise ValueError("invalid transition schedule")
        by_generation[e["generation"]]=e
    if list(by_generation)!=sorted(by_generation):
        raise ValueError("noncanonical transition order")
    previous=vault.GENESIS
    transition_head=GENESIS
    current=initial
    retired=_empty_roles()
    rows=[]
    for g,v in enumerate(views,1):
        if (type(v) is not dict or set(v)!=history.FIELDS
                or any(not hex64(v[k]) for k in ("seal","manifest_pin","root_pin","nonce"))
                or any(type(v[k]) is not str or not v[k] for k in ("primary","replica"))
                or v["seal"] in seen or v["nonce"] in used):
            raise ValueError("invalid or repeated vault descriptor")
        if g in by_generation:
            current,retired,transition_head=_check_transition(by_generation[g],g,previous,
                transition_head,current,reviewers,retired,used)
        if v["nonce"] in used:
            raise ValueError("vault challenge overlaps rotation")
        row={"generation":g,"previous_vault_sha256":previous,"vault_sha256":v["seal"],
             "manifest_sha256":v["manifest_pin"],"root_sha256":v["root_pin"],
             "challenge_sha256":v["nonce"],"custody_roster_sha256":_pin(current),
             "transition_sha256":transition_head}
        rows.append((row,current))
        previous=v["seal"]
        seen.add(previous)
        used.add(v["nonce"])
    if previous!=expected_head:
        raise ValueError("independent terminal vault mismatch")
    plan={"schema_version":"10.6.0","generation_count":expected_count,"terminal_vault_sha256":expected_head,
          "initial_roster_sha256":initial_pin,"review_roster_sha256":reviewer_pin,
          "current_roster_sha256":_pin(current),"terminal_transition_sha256":transition_head,
          "retired":_retired(retired),"challenge_sha256":nonce,"history":[r for r,_ in rows],
          "authorization_granted":False,"release":"HOLD"}
    return plan,rows,current,retired,used


def _audit(views,rows):
    paths,inodes=set(),set()
    checked=[]
    for v,(row,roster) in zip(views,rows):
        for name in ("primary","replica"):
            identity=history._check_path(v[name],paths,inodes)
            result=vault.audit_vault(**history._read_args(v,row,roster,row["custody_roster_sha256"],name))
            if (result.get("vault_integrity_valid") is not True or result.get("vault_sha256")!=row["vault_sha256"]
                    or result.get("generation")!=row["generation"] or result.get("authorization_granted") is not False):
                raise ValueError("historical vault rejected")
            checked.append((v[name],identity))
    paths,inodes=set(),set()
    for name,identity in checked:
        if history._check_path(name,paths,inodes)!=identity:
            raise ValueError("vault changed during audit")


def prepare_transition(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,
                       expected_head,new_roster,transition_nonce,expected_transition_head):
    try:
        views,transitions,initial,reviewers,new_roster=copy.deepcopy((views,transitions,initial,reviewers,new_roster))
        p,rows,current,retired,used=_walk(views,transitions,initial,initial_pin,reviewers,reviewer_pin,
                                        nonce,expected_count,expected_head)
        if p["terminal_transition_sha256"]!=expected_transition_head or transition_nonce in used:
            raise ValueError("transition anchor or nonce mismatch")
        _audit(views,rows)
        claim,_=_transition(expected_count+1,expected_head,expected_transition_head,current,
                            new_roster,reviewers,retired,transition_nonce)
        return _deny("transition prepared hold",transition_prepared=True,claim=claim)
    except ERRORS:
        return _deny("transition preparation denied")


def prepare_plan(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,expected_head):
    try:
        p,*_=_walk(*copy.deepcopy((views,transitions,initial,initial_pin,reviewers,reviewer_pin,
                                  nonce,expected_count,expected_head)))
        return _deny("plan prepared, not independently authenticated",plan=p,plan_sha256=vault._digest(PLAN_DOMAIN,p))
    except ERRORS:
        return _deny("plan denied")


def _claim(plan,plan_pin,expected_transition_head):
    if (not hex64(plan_pin) or vault._digest(PLAN_DOMAIN,plan)!=plan_pin
            or not hex64(expected_transition_head) or plan["terminal_transition_sha256"]!=expected_transition_head):
        raise ValueError("independent succession anchor mismatch")
    return {"schema_version":"10.6.0","plan_sha256":plan_pin,
            "terminal_vault_sha256":plan["terminal_vault_sha256"],
            "terminal_transition_sha256":expected_transition_head,"generation_count":plan["generation_count"],
            "current_roster_sha256":plan["current_roster_sha256"],
            "review_roster_sha256":plan["review_roster_sha256"],
            "retirement_sha256":vault._digest(PLAN_DOMAIN,plan["retired"]),
            "challenge_sha256":plan["challenge_sha256"],"authorization_granted":False,"release":"HOLD"}


def prepare_succession(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,
                       expected_head,plan_pin,expected_transition_head):
    try:
        views,transitions,initial,reviewers=copy.deepcopy((views,transitions,initial,reviewers))
        p,rows,*_=_walk(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,expected_head)
        c=_claim(p,plan_pin,expected_transition_head)
        _audit(views,rows)
        return _deny("succession reviewed hold",succession_prepared=True,both_copies_verified=True,claim=c)
    except ERRORS:
        return _deny("succession preparation denied")


def audit_succession(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,
                     expected_head,plan_pin,expected_transition_head,signatures,expected_review_pin):
    try:
        views,transitions,initial,reviewers,signatures=copy.deepcopy((views,transitions,initial,reviewers,signatures))
        p,rows,*_=_walk(views,transitions,initial,initial_pin,reviewers,reviewer_pin,nonce,expected_count,expected_head)
        c=_claim(p,plan_pin,expected_transition_head)
        _signatures(reviewers,signatures,REVIEW_DOMAIN,c)
        if not hex64(expected_review_pin) or vault._digest(REVIEW_SEAL,{"claim":c,"signatures":signatures})!=expected_review_pin:
            raise ValueError("independent review anchor mismatch")
        _audit(views,rows)
        return _deny("historical custodian succession verified hold",succession_valid=True,both_copies_verified=True,
                     generation_count=expected_count,terminal_vault_sha256=expected_head,
                     terminal_transition_sha256=expected_transition_head,current_roster_sha256=p["current_roster_sha256"],
                     retired=p["retired"],review_sha256=expected_review_pin)
    except ERRORS:
        return _deny("succession audit denied")
