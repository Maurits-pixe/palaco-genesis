#!/usr/bin/env python3
"""v10.5 pinned vault history and dual-copy custody verification, HOLD only."""
import copy
import hashlib
import importlib.util
import stat
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec=importlib.util.spec_from_file_location("vault_v104",
    Path(__file__).with_name("constitutional_evidence_vault.py"))
vault=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vault)
ERRORS=vault.ERRORS
hex64=vault.hex64
PLAN_DOMAIN=b"PALACO-VAULT-HISTORY-PLAN-V10.5\0"
CLAIM_DOMAIN=b"PALACO-DUAL-CUSTODY-HISTORY-V10.5\0"
SEAL_DOMAIN=b"PALACO-DUAL-CUSTODY-HISTORY-SEAL-V10.5\0"
MAX_GENERATIONS=8
FIELDS={"primary","replica","seal","manifest_pin","root_pin","nonce"}


def _deny(reason,**fields):
    return {"schema_version":"10.5.0","history_prepared":False,"history_valid":False,
            "both_copies_verified":False,"replica_history_verified":False,
            "terminal_replay_valid":False,"external_independence_proven":False,
            "global_freshness_proven":False,"authorization_granted":False,
            "release":"HOLD","reason":reason,**fields}


def _roles(roster):
    return (set(roster["keys"]),set(roster["keys"].values()),set(roster["organizations"].values()))


def _plan(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce):
    vault._roster(custodians,custody_pin)
    vault._roster(reviewers,reviewer_pin)
    if any(a&b for a,b in zip(_roles(custodians),_roles(reviewers))):
        raise ValueError("review roles overlap custody")
    if (type(views) is not list or type(expected_count) is not int
            or not 1<=expected_count<=MAX_GENERATIONS or len(views)!=expected_count
            or not hex64(expected_head) or not hex64(nonce)):
        raise ValueError("invalid historical scope")
    previous=vault.GENESIS
    seen={previous}
    challenges={nonce}
    rows=[]
    for generation,v in enumerate(views,1):
        if (type(v) is not dict or set(v)!=FIELDS
                or any(not hex64(v[k]) for k in ("seal","manifest_pin","root_pin","nonce"))
                or v["seal"] in seen or v["nonce"] in challenges):
            raise ValueError("duplicate or invalid historical anchor")
        if any(type(v[k]) is not str or not v[k] for k in ("primary","replica")):
            raise ValueError("invalid path descriptor")
        rows.append({"generation":generation,"previous_vault_sha256":previous,
                     "vault_sha256":v["seal"],"manifest_sha256":v["manifest_pin"],
                     "root_sha256":v["root_pin"],"challenge_sha256":v["nonce"]})
        previous=v["seal"]
        seen.add(previous)
        challenges.add(v["nonce"])
    if previous!=expected_head:
        raise ValueError("independent terminal mismatch")
    return {"schema_version":"10.5.0","generation_count":expected_count,
            "terminal_vault_sha256":expected_head,"custody_roster_sha256":custody_pin,
            "review_roster_sha256":reviewer_pin,"challenge_sha256":nonce,"history":rows}


def prepare_plan(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce):
    try:
        p=_plan(*copy.deepcopy((views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce)))
        return _deny("plan prepared, not independently authenticated",plan=p,plan_sha256=vault._digest(PLAN_DOMAIN,p))
    except ERRORS:
        return _deny("plan denied")


def _check_path(name,paths,inodes):
    p=Path(name)
    if p.is_symlink() or any(q.is_symlink() for q in p.absolute().parents):
        raise ValueError("symlink vault path")
    resolved=p.resolve(strict=True)
    s=resolved.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:
        raise ValueError("nonregular or hardlinked vault")
    ident=(s.st_dev,s.st_ino)
    if resolved in paths or ident in inodes:
        raise ValueError("repeated vault path or inode")
    for suffix in ("-wal","-shm","-journal"):
        if Path(str(resolved)+suffix).exists() or Path(str(resolved)+suffix).is_symlink():
            raise ValueError("unexpected archive sidecar")
    paths.add(resolved)
    inodes.add(ident)
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def _read_args(v,row,custodians,custody_pin,copy_name):
    return dict(path=v[copy_name],expected_seal=row["vault_sha256"],manifest_pin=row["manifest_sha256"],
                root_pin=row["root_sha256"],generation=row["generation"],previous=row["previous_vault_sha256"],
                roster=custodians,roster_pin=custody_pin,nonce=row["challenge_sha256"])


def _audit(views,plan,custodians,custody_pin,mode):
    if mode not in ("both","replica"):
        raise ValueError("explicit recovery mode required")
    paths,inodes=set(),set()
    checked=[]
    for v,row in zip(views,plan["history"]):
        copies=("primary","replica") if mode=="both" else ("replica",)
        if Path(v["primary"]).resolve()==Path(v["replica"]).resolve():
            raise ValueError("primary and replica path equal")
        for name in copies:
            identity=_check_path(v[name],paths,inodes)
            result=vault.audit_vault(**_read_args(v,row,custodians,custody_pin,name))
            if (result.get("vault_integrity_valid") is not True
                    or result.get("vault_sha256")!=row["vault_sha256"]
                    or result.get("generation")!=row["generation"]
                    or result.get("authorization_granted") is not False):
                raise ValueError("historical copy denied")
            checked.append((v[name],identity))
    # Detect ordinary changes through end of audit, not a simultaneous atomic snapshot.
    paths,inodes=set(),set()
    for name,identity in checked:
        if _check_path(name,paths,inodes)!=identity:
            raise ValueError("archive changed during verification")


def _claim(plan,plan_pin):
    if not hex64(plan_pin) or vault._digest(PLAN_DOMAIN,plan)!=plan_pin:
        raise ValueError("independent plan pin mismatch")
    return {"schema_version":"10.5.0","plan_sha256":plan_pin,
            "terminal_vault_sha256":plan["terminal_vault_sha256"],
            "generation_count":plan["generation_count"],
            "custody_roster_sha256":plan["custody_roster_sha256"],
            "review_roster_sha256":plan["review_roster_sha256"],
            "challenge_sha256":plan["challenge_sha256"],
            "assertion":"DUAL_COPY_HISTORY_REVIEW","authorization_granted":False,"release":"HOLD"}


def _verify(claim,signatures,reviewers,reviewer_pin,expected_review_pin):
    keys=vault._roster(reviewers,reviewer_pin)
    if type(signatures) is not dict or set(signatures)!=set(keys):
        raise ValueError("complete review signatures required")
    for k,key in keys.items():
        sig=signatures[k]
        if type(sig) is not str or len(sig)!=128 or sig!=sig.lower() or any(c not in "0123456789abcdef" for c in sig):
            raise ValueError("invalid review signature")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig),CLAIM_DOMAIN+vault._canonical(claim))
    seal=hashlib.sha256(SEAL_DOMAIN+vault._canonical({"claim":claim,"signatures":signatures})).hexdigest()
    if not hex64(expected_review_pin) or seal!=expected_review_pin:
        raise ValueError("independent review anchor mismatch")


def prepare_history(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce,plan_pin):
    try:
        views,custodians,reviewers=copy.deepcopy((views,custodians,reviewers))
        p=_plan(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce)
        c=_claim(p,plan_pin)
        _audit(views,p,custodians,custody_pin,"both")
        return _deny("dual-copy history reviewed hold",history_prepared=True,both_copies_verified=True,claim=c)
    except ERRORS:
        return _deny("history preparation denied")


def audit_history(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce,
                  plan_pin,signatures,expected_review_pin):
    try:
        views,custodians,reviewers,signatures=copy.deepcopy((views,custodians,reviewers,signatures))
        p=_plan(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce)
        c=_claim(p,plan_pin)
        _verify(c,signatures,reviewers,reviewer_pin,expected_review_pin)
        _audit(views,p,custodians,custody_pin,"both")
        return _deny("pinned dual-copy history verified hold",history_valid=True,both_copies_verified=True,
                     replica_history_verified=True,review_sha256=expected_review_pin,
                     generation_count=expected_count,terminal_vault_sha256=expected_head)
    except ERRORS:
        return _deny("history audit denied")


def recover_from_replicas(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce,
                          plan_pin,signatures,expected_review_pin,seconds=120,memory_mib=1024):
    try:
        vault.snapshot.assurance._limits(seconds,memory_mib)
        views,custodians,reviewers,signatures=copy.deepcopy((views,custodians,reviewers,signatures))
        p=_plan(views,expected_count,expected_head,custodians,custody_pin,reviewers,reviewer_pin,nonce)
        c=_claim(p,plan_pin)
        _verify(c,signatures,reviewers,reviewer_pin,expected_review_pin)
        _audit(views,p,custodians,custody_pin,"replica")
        report=vault.replay_vault(**_read_args(views[-1],p["history"][-1],custodians,custody_pin,"replica"),
                                  seconds=seconds,memory_mib=memory_mib)
        if (report.get("vault_replay_valid") is not True or report.get("vault_integrity_valid") is not True
                or report.get("vault_sha256")!=expected_head or report.get("generation")!=expected_count
                or report.get("authorization_granted") is not False or report.get("release")!="HOLD"):
            return _deny("replica history verified, terminal replay denied",history_valid=True,
                         replica_history_verified=True,terminal_vault_sha256=expected_head)
        # Revalidate all replica bytes and anchors after terminal replay.
        _audit(views,p,custodians,custody_pin,"replica")
        return _deny("replica history and terminal replay verified hold",history_valid=True,
                     replica_history_verified=True,terminal_replay_valid=True,
                     generation_count=expected_count,terminal_vault_sha256=expected_head,
                     review_sha256=expected_review_pin,replay_report=report)
    except ERRORS:
        return _deny("replica recovery denied")
