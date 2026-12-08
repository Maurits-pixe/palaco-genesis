#!/usr/bin/env python3
"""v6.7 independent custody claims and self-contained temporal evidence recovery."""
import copy
import hashlib
import importlib.util
import json
import os
import sqlite3
import stat
from contextlib import ExitStack
from pathlib import Path

_spec=importlib.util.spec_from_file_location("durable_dual_tsa_v66",
    Path(__file__).with_name("rfc3161_durable_dual_tsa_evidence.py"))
base=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
ledger,remote,registry,evidence=base.ledger,base.remote,base.registry,base.evidence
SNAPSHOT_DOMAIN=b"PALACO-TEMPORAL-REPLICA-SNAPSHOT-V6.7\x00"
ROSTER_DOMAIN=b"PALACO-TEMPORAL-REPLICA-ROSTER-V6.7\x00"
RECEIPT_DOMAIN=b"PALACO-TEMPORAL-REPLICA-CUSTODY-V6.7\x00"
MAX_SNAPSHOT=32*1024*1024


def _deny(reason,**fields):
    return {**base._deny(reason),"temporal_replica_receipts_valid":False,
            "stored_temporal_replicas_valid":False,"recovery_candidate_valid":False,
            "external_custody_proven":False,"recovery_activated":False,**fields}


def _digest(raw):
    return hashlib.sha256(SNAPSHOT_DOMAIN+raw).hexdigest()


def _config_pins(config):
    return {"genesis_policy_sha256":config[0],"genesis_trust_sha256":config[1],
            "time_roster_sha256":config[3],"tsa_policy_sha256":config[5]}


def _capture(path,head,count,config):
    conn=base._open(path,False)
    try:
        base._scan(conn,head,count,config)
        rows,total=[],0
        for seq,prev,size,raw,digest in conn.execute(
                "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=12582912 "
                "THEN raw ELSE NULL END,digest FROM dual_tsa_evidence ORDER BY seq"):
            total+=size
            if type(raw) is not bytes or total>MAX_SNAPSHOT//2 or len(rows)>=base.MAX_EVENTS:
                raise ValueError("replica snapshot exceeds budget")
            rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
        raw=registry._canonical({"schema_version":"6.7.0","head":head,"count":count,
                                 "pins":_config_pins(config),"rows":rows})
        if not 1<=len(raw)<=MAX_SNAPSHOT:
            raise ValueError("snapshot capacity exceeded")
        return raw
    finally:
        conn.close()


def _replay(raw,head,count,config):
    if (type(raw) is not bytes or not 1<=len(raw)<=MAX_SNAPSHOT
            or not remote._hex(head) or type(count) is not int or not 1<=count<=base.MAX_EVENTS):
        raise ValueError("invalid snapshot or anchor")
    snapshot=json.loads(raw.decode("utf-8"))
    if (type(snapshot) is not dict or set(snapshot)!={"schema_version","head","count","pins","rows"}
            or snapshot["schema_version"]!="6.7.0" or snapshot["head"]!=head
            or type(snapshot["count"]) is not int or snapshot["count"]!=count
            or snapshot["pins"]!=_config_pins(config)
            or type(snapshot["rows"]) is not list or len(snapshot["rows"])!=count
            or registry._canonical(snapshot)!=raw):
        raise ValueError("snapshot binding mismatch")
    base.anchor._validate_policy(config[4],config[5])
    prior,nonces,source_nonces=[],set(),set()
    previous,divergence,total=base.GENESIS,None,0
    historical_ids,historical_keys,historical_orgs=set(),set(),set()
    heads=[previous]
    for seq,row in enumerate(snapshot["rows"],1):
        if type(row) is not dict or set(row)!={"seq","previous","raw","digest"}:
            raise ValueError("invalid snapshot row")
        encoded=row["raw"]
        if type(encoded) is not str or len(encoded)>2*base.MAX_BYTES:
            raise ValueError("invalid encoded evidence")
        body=bytes.fromhex(encoded)
        total+=len(body)
        if (body.hex()!=encoded or not 1<=len(body)<=base.MAX_BYTES or total>MAX_SNAPSHOT//2
                or type(row["seq"]) is not int or row["seq"]!=seq or row["previous"]!=previous
                or base._hash(previous,seq,body)!=row["digest"]):
            raise ValueError("snapshot chain mismatch")
        event=json.loads(body.decode("utf-8"))
        if registry._canonical(event)!=body:
            raise ValueError("noncanonical evidence event")
        divergence=base._classify(event,config,prior,nonces,source_nonces,divergence is not None)
        h,_,_,_=base._replay(event["rows"],event["head"],event["count"],config)
        states,_,_=ledger.history._history(**h)
        for sid,m in states[len(states)]["members"].items():
            historical_ids.add(sid)
            historical_keys.add(m["key"])
            historical_orgs.add(m["organization"])
        previous=row["digest"]
        heads.append(previous)
    if previous!=head:
        raise ValueError("snapshot terminal mismatch")
    historical_ids.update(config[2]["keys"])
    historical_keys.update(config[2]["keys"].values())
    historical_orgs.update(config[2]["organizations"].values())
    historical_ids.update(config[4])
    historical_orgs.update(p["organization"] for p in config[4].values())
    return {"heads":tuple(heads),"divergence":divergence,"nonces":nonces|source_nonces,
            "ids":historical_ids,"keys":historical_keys,"orgs":historical_orgs}


def export_temporal_snapshot(path,head,count,genesis_policy_pin,genesis_trust_pin,
                             time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin):
    """Return canonical bounded bytes; no file export or network action."""
    try:
        config=copy.deepcopy((genesis_policy_pin,genesis_trust_pin,time_roster,time_roster_pin,
                              tsa_policy,expected_tsa_policy_pin))
        if type(count) is not int or count<1:
            return _deny("empty temporal snapshot denied")
        raw=_capture(path,head,count,config)
        state=_replay(raw,head,count,config)
        return _deny("verified temporal snapshot hold",dual_tsa_evidence_ledger_valid=True,
                     snapshot_bytes=raw,snapshot_sha256=_digest(raw),
                     temporal_quarantine_active=state["divergence"] is not None)
    except evidence.ERRORS:
        return _deny("temporal snapshot export denied")


def _claim(snapshot_sha256,head,count,config,roster_pin,challenge,quarantine):
    return {"schema_version":"6.7.0","snapshot_sha256":snapshot_sha256,
            "evidence_head_sha256":head,"evidence_event_count":count,
            "pins":_config_pins(config),"replica_roster_sha256":roster_pin,
            "challenge_sha256":challenge,"temporal_quarantine_active":quarantine}


def _verify(raw,head,count,expected_snapshot_sha256,genesis_policy_pin,genesis_trust_pin,
            time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin,
            replica_roster,replica_roster_pin,challenge,signatures):
    config=(genesis_policy_pin,genesis_trust_pin,time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin)
    state=_replay(raw,head,count,config)
    if (not remote._hex(expected_snapshot_sha256) or _digest(raw)!=expected_snapshot_sha256
            or not remote._hex(challenge) or challenge in state["nonces"]
            or not remote._hex(replica_roster_pin)
            or remote._digest(ROSTER_DOMAIN,replica_roster)!=replica_roster_pin
            or set(replica_roster["keys"]).intersection(state["ids"])):
        raise ValueError("replica policy or replay mismatch")
    claim=_claim(expected_snapshot_sha256,head,count,config,replica_roster_pin,challenge,
                 state["divergence"] is not None)
    evidence._quorum(replica_roster,signatures,RECEIPT_DOMAIN,registry._canonical(claim),
                     state["keys"],state["orgs"])
    return state


def verify_temporal_replica_receipts(**inputs):
    """Check independent signed claims over exact bytes, not real off-host storage."""
    try:
        state=_verify(**copy.deepcopy(inputs))
        return _deny("independent replica claims verified hold",
                     temporal_replica_receipts_valid=True,dual_tsa_evidence_ledger_valid=True,
                     temporal_quarantine_active=state["divergence"] is not None,
                     temporal_split_view_detected=state["divergence"] is not None)
    except evidence.ERRORS:
        return _deny("temporal replica claims denied")


def verify_stored_temporal_replicas(replica_paths,**inputs):
    """Read distinct, regular local files with exact verified content; no remote proof."""
    try:
        args=copy.deepcopy(inputs)
        paths=copy.deepcopy(replica_paths)
        state=_verify(**args)
        if (type(paths) is not dict or set(paths)!=set(args["replica_roster"]["keys"])
                or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_NONBLOCK")):
            raise ValueError("invalid paths or platform")
        seen=set()
        with ExitStack() as stack:
            for path in paths.values():
                if type(path) is not str or not Path(path).is_absolute():
                    raise ValueError("absolute replica path required")
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                stack.callback(os.close,fd)
                before=os.fstat(fd)
                identity=(before.st_dev,before.st_ino)
                if (not stat.S_ISREG(before.st_mode) or identity in seen
                        or before.st_size!=len(args["raw"]) or before.st_size>MAX_SNAPSHOT):
                    raise ValueError("invalid or shared replica file")
                seen.add(identity)
                with os.fdopen(os.dup(fd),"rb") as stream:
                    raw=stream.read(MAX_SNAPSHOT+1)
                after=os.fstat(fd)
                if (raw!=args["raw"] or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                        !=(after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
                    raise ValueError("replica changed or differs")
        return _deny("distinct local replicas verified hold",temporal_replica_receipts_valid=True,
                     stored_temporal_replicas_valid=True,dual_tsa_evidence_ledger_valid=True,
                     temporal_quarantine_active=state["divergence"] is not None)
    except evidence.ERRORS:
        return _deny("stored temporal replica verification denied")


def verify_temporal_recovery_candidate(previous_inputs,candidate_inputs):
    """Verify exact append-only successor or identical recovery; never restore in place."""
    try:
        a,b=copy.deepcopy((previous_inputs,candidate_inputs))
        old,new=_verify(**a),_verify(**b)
        policy_fields=("genesis_policy_pin","genesis_trust_pin","time_roster","time_roster_pin",
                       "tsa_policy","expected_tsa_policy_pin","replica_roster","replica_roster_pin")
        if (any(a[k]!=b[k] for k in policy_fields)
                or len(new["heads"])<len(old["heads"])
                or new["heads"][:len(old["heads"])]!=old["heads"]
                or (old["divergence"] is not None and new["divergence"]!=old["divergence"])
                or a["challenge"]==b["challenge"]):
            raise ValueError("recovery rollback, fork, policy substitution or challenge reuse")
        # A newer source may not reuse a prior replica challenge.
        if a["challenge"] in new["nonces"] or b["challenge"] in old["nonces"]:
            raise ValueError("cross-recovery nonce reuse")
        return _deny("recovery ancestry verified no activation",recovery_candidate_valid=True,
                     temporal_replica_receipts_valid=True,dual_tsa_evidence_ledger_valid=True,
                     temporal_quarantine_active=new["divergence"] is not None,
                     temporal_split_view_detected=new["divergence"] is not None,
                     strict_extension=len(new["heads"])>len(old["heads"]),
                     recovery_head_sha256=b["head"],recovery_event_count=b["count"])
    except evidence.ERRORS:
        return _deny("temporal recovery candidate denied")
