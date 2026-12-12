#!/usr/bin/env python3
"""v7.1 offline recovery witness succession and independent checkpoint review."""
import copy
import importlib.util
from pathlib import Path


def _load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


base=_load("recovery_attestation_v70","rfc3161_independent_recovery_attestation.py")
authority=_load("constitutional_authority_v60","rfc3161_constitutional_checkpoint_authority.py")
remote,registry,evidence=base.remote,base.registry,base.evidence
ROSTER_DOMAIN=b"PALACO-RECOVERY-WITNESS-STATE-V7.1\x00"
CHAIN_DOMAIN=b"PALACO-RECOVERY-WITNESS-HISTORY-V7.1\x00"
SUBJECT_DOMAIN=b"PALACO-RECOVERY-CHECKPOINT-SUBJECT-V7.1\x00"
TRANSITION_DOMAIN=b"PALACO-RECOVERY-WITNESS-TRANSITION-V7.1\x00"
CHECKPOINT_DOMAIN=b"PALACO-INDEPENDENT-RECOVERY-CHECKPOINT-V7.1\x00"
CHECKPOINT_ROSTER_DOMAIN=b"PALACO-RECOVERY-CHECKPOINT-ROSTER-V7.1\x00"
MAX_REVISIONS=16
MAX_ENTRY=65536


def _deny(reason,**fields):
    return {**base._deny(reason),"historical_recovery_succession_valid":False,
            "independent_recovery_checkpoint_valid":False,
            "recovery_witness_roster_activated":False,**fields}


def _pin(roster):
    return remote._digest(ROSTER_DOMAIN,roster)


def _active(roster):
    members={sid:m for sid,m in roster["members"].items() if sid not in roster["revoked"]}
    return {"keys":{sid:m["key"] for sid,m in members.items()},
            "organizations":{sid:m["organization"] for sid,m in members.items()},"revoked":[]}


def _validate(roster,state):
    authority._validate_roster(roster)
    if not 2<=len(_active(roster)["keys"])<=8:
        raise ValueError("invalid active recovery witness count")
    for sid,m in roster["members"].items():
        if sid in state["ids"] or m["key"] in state["keys"] or m["organization"] in state["orgs"]:
            raise ValueError("historical recovery role collision")


def _origin(attestation_inputs):
    a=attestation_inputs
    if (type(a) is not dict or set(a)!={"path","head","count","recovery_inputs",
            "expected_manifest_pin","expected_file_sha256","roster","roster_pin"}
            or type(a["count"]) is not int or not 1<=a["count"]<=base.MAX_EVENTS):
        raise ValueError("invalid pinned attestation origin")
    for key in ("journal_path","destination"):
        evidence._separate(a["path"],a["recovery_inputs"][key])
    subject,state=base._subject(a["recovery_inputs"],a["expected_manifest_pin"])
    if subject["file_sha256"]!=a["expected_file_sha256"]:
        raise ValueError("physical file anchor mismatch")
    conn=base._open(a["path"],False)
    try:
        used=base._scan(conn,a["head"],a["count"],subject,state,a["roster"],a["roster_pin"])
    finally:
        conn.close()
    r=a["roster"]
    # v7.0 does not retain historical key material for out-of-roster revocations.
    # Require explicit clean genesis instead of silently forgetting revoked IDs.
    if r["revoked"]!=[]:
        raise ValueError("historical revoked identities require a different genesis migration")
    old={"revision":1,"previous_sha256":"0"*64,"revoked":[],
         "members":{sid:{"key":key,"organization":r["organizations"][sid]}
                    for sid,key in r["keys"].items()}}
    _validate(old,state)
    context={"schema_version":"7.1.0","subject_sha256":remote._digest(SUBJECT_DOMAIN,subject),
             "attestation_head_sha256":a["head"],"attestation_event_count":a["count"],
             "origin_roster_sha256":a["roster_pin"],
             "genesis_state_sha256":_pin(old),
             "temporal_quarantine_active":subject["manifest"]["temporal_quarantine_active"]}
    chain=remote._digest(CHAIN_DOMAIN,context)
    return context,old,chain,state,set(used)|state["nonces"]


def _transition(context,old,new,head,nonce):
    return {"schema_version":"7.1.0","origin":context,"previous_chain_sha256":head,
            "previous_roster_sha256":_pin(old),"successor_roster_sha256":_pin(new),
            "previous_revision":old["revision"],"successor_revision":new["revision"],
            "challenge_sha256":nonce}


def _next(head,entry):
    return remote._digest(CHAIN_DOMAIN,{"previous":head,"entry":entry})


def _history(context,old,head,state,used,transitions,terminal_pin,terminal_chain,revision):
    if (type(transitions) is not list or len(transitions)>=MAX_REVISIONS
            or type(revision) is not int or revision!=len(transitions)+1
            or not remote._hex(terminal_pin) or not remote._hex(terminal_chain)):
        raise ValueError("invalid independent history anchors")
    for entry in transitions:
        if (type(entry) is not dict or set(entry)!={"successor","nonce","old_signatures","new_signatures"}
                or len(registry._canonical(entry))>MAX_ENTRY):
            raise ValueError("invalid succession entry")
        new,nonce=entry["successor"],entry["nonce"]
        _validate(new,state)
        if (not remote._hex(nonce) or nonce in used
                or new["revision"]!=old["revision"]+1 or new["previous_sha256"]!=_pin(old)
                or not set(old["revoked"]).issubset(new["revoked"])
                or any(new["members"].get(sid)!=m for sid,m in old["members"].items())
                or (new["members"]==old["members"] and new["revoked"]==old["revoked"])):
            raise ValueError("rollback, reassignment, replay or no-op")
        raw=registry._canonical(_transition(context,old,new,head,nonce))
        evidence._quorum(_active(old),entry["old_signatures"],TRANSITION_DOMAIN,raw)
        evidence._quorum(_active(new),entry["new_signatures"],TRANSITION_DOMAIN,raw)
        used.add(nonce)
        head=_next(head,entry)
        old=new
    if _pin(old)!=terminal_pin or head!=terminal_chain:
        raise ValueError("independent terminal history mismatch")
    return old,head,used


def _checkpoint(context,roster,head,checkpoint_roster_pin,nonce):
    return {"schema_version":"7.1.0","origin":context,"terminal_roster_sha256":_pin(roster),
            "terminal_chain_sha256":head,"terminal_revision":roster["revision"],
            "checkpoint_roster_sha256":checkpoint_roster_pin,"challenge_sha256":nonce}


def prepare_recovery_succession_origin(attestation_inputs):
    try:
        context,old,head,_,_=_origin(copy.deepcopy(attestation_inputs))
        return _deny("recovery succession origin reviewed hold",
                     recovery_attestation_ledger_valid=True,origin=context,
                     genesis_roster=old,genesis_chain_sha256=head)
    except base.retrieval.ERRORS:
        return _deny("invalid recovery succession origin")


def verify_recovery_admission_checkpoint(attestation_inputs,transitions,terminal_roster_pin,
        terminal_chain_pin,expected_revision,checkpoint_roster,checkpoint_roster_pin,
        checkpoint_nonce,checkpoint_signatures,expected_checkpoint_pin):
    """Review the full historical chain and independent checkpoint; never grant admission."""
    try:
        a,transitions,cp,sigs=copy.deepcopy((attestation_inputs,transitions,
                                           checkpoint_roster,checkpoint_signatures))
        context,old,head,state,used=_origin(a)
        old,head,used=_history(context,old,head,state,used,transitions,
                              terminal_roster_pin,terminal_chain_pin,expected_revision)
        if (not remote._hex(checkpoint_nonce) or checkpoint_nonce in used
                or not remote._hex(checkpoint_roster_pin)
                or remote._digest(CHECKPOINT_ROSTER_DOMAIN,cp)!=checkpoint_roster_pin
                or set(cp["keys"]).intersection(state["ids"]|set(old["members"]))):
            raise ValueError("checkpoint role or replay mismatch")
        claim=_checkpoint(context,old,head,checkpoint_roster_pin,checkpoint_nonce)
        digest=remote._digest(CHECKPOINT_DOMAIN,claim)
        if not remote._hex(expected_checkpoint_pin) or digest!=expected_checkpoint_pin:
            raise ValueError("independent checkpoint pin mismatch")
        evidence._quorum(cp,sigs,CHECKPOINT_DOMAIN,registry._canonical(claim),
            state["keys"]|{m["key"] for m in old["members"].values()},
            state["orgs"]|{m["organization"] for m in old["members"].values()})
        return _deny("historical succession and independent checkpoint reviewed hold",
                     recovery_attestation_ledger_valid=True,
                     historical_recovery_succession_valid=True,independent_recovery_checkpoint_valid=True,
                     constitutional_recovery_review_valid=True,
                     temporal_quarantine_active=context["temporal_quarantine_active"],
                     terminal_revision=old["revision"],terminal_roster_sha256=_pin(old),
                     terminal_chain_sha256=head,checkpoint_sha256=digest,
                     revoked_witness_ids=old["revoked"])
    except base.retrieval.ERRORS:
        return _deny("recovery succession or independent checkpoint denied")
