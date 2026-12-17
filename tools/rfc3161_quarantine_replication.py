#!/usr/bin/env python3
"""v7.6 isolated quarantine replication and sealed pair reconstruction."""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("quarantine_v75",
    Path(__file__).with_name("rfc3161_cross_register_quarantine_enforcement.py"))
freeze=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(freeze)
handoff,conflict,remote,registry,evidence=freeze.handoff,freeze.conflict,freeze.remote,freeze.registry,freeze.evidence
ERRORS=freeze.ERRORS
DOMAIN=b"PALACO-QUARANTINE-REPLICA-V7.6\x00"
ROSTER_DOMAIN=b"PALACO-QUARANTINE-REPLICA-ROSTER-V7.6\x00"
CONFIG_FIELDS={"publication_inputs","anchor_roster","anchor_pin","reviewers","review_pin",
               "custodians","custodian_pin","expected_conflict_pin","expected_seal_pin"}


def _deny(reason,**fields):
    return {**freeze._deny(reason),"quarantine_replica_claims_valid":False,
            "quarantine_pair_reconstructed":False,"quarantine_replica_pair_valid":False,
            "distributed_enforcement_proven":False,"external_replication_proven":False,**fields}


def _decode(raw,config):
    if (type(config) is not dict or set(config)!=CONFIG_FIELDS
            or type(raw) is not bytes or not 1<=len(raw)<=freeze.MAX_SEAL
            or not remote._hex(config["expected_seal_pin"])
            or hashlib.sha256(freeze.SEAL_DOMAIN+raw).hexdigest()!=config["expected_seal_pin"]):
        raise ValueError("invalid pinned seal")
    seal=json.loads(raw.decode("utf-8"))
    if registry._canonical(seal)!=raw:
        raise ValueError("noncanonical seal")
    origin=handoff._origin(config["publication_inputs"])
    divergence=freeze._verify(seal,origin,config["anchor_roster"],config["anchor_pin"],
        config["reviewers"],config["review_pin"],config["custodians"],config["custodian_pin"],
        config["expected_conflict_pin"])
    _,a,b=conflict._compare(seal["conflict"]["views"],origin,config["anchor_roster"],config["anchor_pin"])
    state=origin[2]
    members=list(a[1]["members"].items())+list(b[1]["members"].items())
    ids=state["ids"]|{sid for sid,_ in members}
    keys=state["keys"]|{m["key"] for _,m in members}
    orgs=state["orgs"]|{m["organization"] for _,m in members}
    for role in ("anchor_roster","reviewers","custodians"):
        roster=config[role]
        ids.update(roster["keys"])
        keys.update(roster["keys"].values())
        orgs.update(roster["organizations"].values())
    used=a[2]|b[2]|{seal["claim"]["challenge_sha256"],
                     seal["conflict"]["claim"]["challenge_sha256"]}
    return seal,divergence,ids,keys,orgs,used


def _capture(left,right,config):
    for p in (left,right):
        handoff._separate(p,config["publication_inputs"])
    conn=freeze._connect(left,right,False)
    try:
        raw,digest=freeze._read_seal(conn,"main")
        if (freeze._read_seal(conn,"rival")!=(raw,digest)
                or digest!=config["expected_seal_pin"]):
            raise ValueError("dual seal mismatch")
        seal,*_=_decode(raw,config)
        freeze._match(conn,seal["conflict"])
        return raw
    finally:
        conn.close()


def export_quarantine_replica(left,right,config):
    """Export exact verified seal bytes containing both complete signed views."""
    try:
        raw=_capture(left,right,copy.deepcopy(config))
        return _deny("verified quarantine package hold",dual_register_quarantine_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     package_bytes=raw,package_sha256=hashlib.sha256(raw).hexdigest())
    except ERRORS:
        return _deny("quarantine package export denied")


def _claim(raw,config,roster_pin,nonce):
    return {"schema_version":"7.6.0","package_sha256":hashlib.sha256(raw).hexdigest(),
            "package_bytes":len(raw),"seal_sha256":config["expected_seal_pin"],
            "conflict_sha256":config["expected_conflict_pin"],
            "replica_roster_sha256":roster_pin,"challenge_sha256":nonce,
            "quarantine_required":True}


def _verify(raw,config,roster,roster_pin,nonce,signatures):
    seal,divergence,ids,keys,orgs,used=_decode(raw,config)
    if (not remote._hex(roster_pin) or remote._digest(ROSTER_DOMAIN,roster)!=roster_pin
            or not remote._hex(nonce) or nonce in used
            or set(roster["keys"]).intersection(ids)):
        raise ValueError("replica role, policy or nonce mismatch")
    evidence._quorum(roster,signatures,DOMAIN,
                     registry._canonical(_claim(raw,config,roster_pin,nonce)),keys,orgs)
    return seal,divergence


def verify_quarantine_replica_claims(raw,config,roster,roster_pin,nonce,signatures):
    try:
        _,divergence=_verify(*copy.deepcopy((raw,config,roster,roster_pin,nonce,signatures)))
        return _deny("replica claims verified hold",quarantine_replica_claims_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("quarantine replica claims denied")


def _build(path,view,raw,digest):
    conn=handoff._open(path,True)
    try:
        for row in view["rows"]:
            conn.execute("INSERT INTO publication_handoffs VALUES (?,?,?,?)",
                         (row["seq"],row["previous"],bytes.fromhex(row["raw"]),row["digest"]))
        freeze._install(conn,"main",raw,digest)
        if freeze._read_seal(conn,"main")!=(raw,digest):
            raise ValueError("reconstruction fence mismatch")
        conn.execute("COMMIT")
    finally:
        conn.close()
    with open(path,"rb") as stream:
        os.fsync(stream.fileno())


def _sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reconstruct_quarantined_pair(parent,raw,config,roster,roster_pin,nonce,signatures):
    """Create new private recovery directory, never overwrite or activate a live file."""
    created=None
    try:
        raw,config,roster,signatures=copy.deepcopy((raw,config,roster,signatures))
        seal,divergence=_verify(raw,config,roster,roster_pin,nonce,signatures)
        if (type(parent) is not str or not Path(parent).is_absolute()
                or Path(parent).resolve()!=Path(parent) or not Path(parent).is_dir()
                or not hasattr(os,"O_DIRECTORY") or not hasattr(os,"O_NOFOLLOW")):
            raise ValueError("trusted canonical recovery parent required")
        created=tempfile.mkdtemp(prefix="palaco-quarantine-",dir=parent)
        paths=[str(Path(created)/name) for name in ("view-a.sqlite","view-b.sqlite")]
        for path,view in zip(paths,seal["conflict"]["views"]):
            _build(path,view,raw,config["expected_seal_pin"])
        if _capture(*paths,config)!=raw:
            raise ValueError("reconstructed pair differs")
        _sync_dir(created)
        _sync_dir(parent)
        return _deny("isolated quarantined pair reconstructed hold",
                     quarantine_replica_claims_valid=True,quarantine_pair_reconstructed=True,
                     quarantine_replica_pair_valid=True,dual_register_write_fences_installed=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True,
                     recovery_directory=created,recovery_paths=paths,divergence_handoff_index=divergence)
    except ERRORS:
        if created is not None:
            # Only the fresh private directory created by this invocation.
            shutil.rmtree(created,ignore_errors=True)
        return _deny("quarantined pair reconstruction denied")


def audit_quarantine_replica_pair(left,right,raw,config,roster,roster_pin,nonce,signatures):
    try:
        raw,config,roster,signatures=copy.deepcopy((raw,config,roster,signatures))
        _,divergence=_verify(raw,config,roster,roster_pin,nonce,signatures)
        if _capture(left,right,config)!=raw:
            raise ValueError("replica pair differs")
        return _deny("replica pair independently audited hold",
                     quarantine_replica_claims_valid=True,quarantine_replica_pair_valid=True,
                     dual_register_write_fences_installed=True,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,divergence_handoff_index=divergence)
    except ERRORS:
        return _deny("quarantine replica pair audit denied")
