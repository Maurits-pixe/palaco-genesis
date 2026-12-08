#!/usr/bin/env python3
"""v7.9 signed sender reservation authorization and read-only receipt reconciliation."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

_spec=importlib.util.spec_from_file_location("receiver_v78",
    Path(__file__).with_name("rfc3161_authenticated_quarantine_receiver.py"))
receiver=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(receiver)
distribution,replica,remote,registry=receiver.distribution,receiver.replica,receiver.remote,receiver.registry
evidence=replica.evidence
ERRORS=receiver.ERRORS
ROSTER_DOMAIN=b"PALACO-QUARANTINE-SENDER-AUTHORITY-V7.9\x00"
AUTH_DOMAIN=b"PALACO-SENDER-RESERVATION-AUTHORIZATION-V7.9\x00"
RECONCILE_DOMAIN=b"PALACO-RECEIVER-RECONCILIATION-V7.9\x00"
MAX_ENVELOPE=14*1024*1024
RESERVATION_FIELDS={"kind","sender_previous","sender_count","sender_reservation_sha256","reservation","recipient"}


def _deny(reason,**fields):
    return {**receiver._deny(reason),"sender_reservation_authorization_valid":False,
            "original_receipt_reconciled":False,"receiver_reconciliation_valid":False,
            "sender_authority_activated":False,**fields}


def _claim(event,policy_pin,authority_pin):
    return {"schema_version":"7.9.0","sender_reservation_sha256":event["sender_reservation_sha256"],
            "sender_previous_sha256":event["sender_previous"],"sender_count":event["sender_count"],
            "reservation_envelope_sha256":hashlib.sha256(registry._canonical(event)).hexdigest(),
            "policy_sha256":policy_pin,"authority_roster_sha256":authority_pin,
            "recipient":event["recipient"],"quarantine_required":True}


def _verify(event,config,roster,roster_pin,endpoints,policy_pin,sid,authority,authority_pin,signatures):
    if (type(event) is not dict or set(event)!=RESERVATION_FIELDS
            or len(registry._canonical(event))>MAX_ENVELOPE
            or not remote._hex(authority_pin)
            or remote._digest(ROSTER_DOMAIN,authority)!=authority_pin):
        raise ValueError("invalid sender authority envelope")
    distribution._check_policy(config,roster,roster_pin,endpoints,policy_pin)
    used=set()
    raw=receiver._reserve(event,config,roster,roster_pin,endpoints,policy_pin,sid,used)
    _,_,ids,keys,orgs,upstream=replica._decode(raw,config)
    ids.update(roster["keys"])
    keys.update(roster["keys"].values())
    orgs.update(roster["organizations"].values())
    if set(authority["keys"]).intersection(ids):
        raise ValueError("sender authority identity overlap")
    evidence._quorum(authority,signatures,AUTH_DOMAIN,
                     registry._canonical(_claim(event,policy_pin,authority_pin)),keys,orgs)
    return raw,used|upstream


def verify_sender_reservation_authorization(event,config,roster,roster_pin,endpoints,policy_pin,
                                            sid,authority,authority_pin,signatures):
    try:
        _verify(*copy.deepcopy((event,config,roster,roster_pin,endpoints,policy_pin,
                                sid,authority,authority_pin,signatures)))
        return _deny("sender reservation authorization reviewed hold",
                     sender_reservation_authorization_valid=True)
    except ERRORS:
        return _deny("sender reservation authorization denied")


def receive_authorized_quarantine(path,head,count,parent,config,roster,roster_pin,endpoints,
        policy_pin,sid,signing_key,event,authority,authority_pin,signatures):
    """Require independent authority signatures before invoking the v7.8 receiver."""
    try:
        event,config,roster,endpoints,authority,signatures=copy.deepcopy(
            (event,config,roster,endpoints,authority,signatures))
        raw,_=_verify(event,config,roster,roster_pin,endpoints,policy_pin,sid,
                      authority,authority_pin,signatures)
        request=event["reservation"]
        out=receiver.receive_quarantine_package(path,head,count,parent,config,roster,roster_pin,
             endpoints,policy_pin,sid,signing_key,raw,request["nonces"][sid],request,
             event["sender_previous"],event["sender_count"],event["sender_reservation_sha256"])
        return {**out,"sender_reservation_authorization_valid":True,"sender_authority_activated":False}
    except ERRORS:
        return _deny("authorized receiver denied")


def _reconciliation_claim(event,completion,att,head,count,policy_pin,authority_pin,nonce):
    return {"schema_version":"7.9.0","recipient":event["recipient"],
            "sender_reservation_sha256":event["sender_reservation_sha256"],
            "receiver_head_sha256":head,"receiver_event_count":count,
            "policy_sha256":policy_pin,"authority_roster_sha256":authority_pin,
            "completion_sha256":hashlib.sha256(registry._canonical(completion)).hexdigest(),
            "enforcement_attestation_sha256":hashlib.sha256(registry._canonical(att)).hexdigest(),
            "challenge_sha256":nonce,"quarantine_required":True}


def reconcile_authorized_receipt(path,head,count,parent,config,roster,roster_pin,endpoints,
        policy_pin,sid,signing_key,event,authority,authority_pin,signatures,reconciliation_nonce):
    """Read-only reissue of a committed receipt, with a fresh signed response challenge."""
    conn=None
    try:
        event,config,roster,endpoints,authority,signatures=copy.deepcopy(
            (event,config,roster,endpoints,authority,signatures))
        _,upstream=_verify(event,config,roster,roster_pin,endpoints,policy_pin,sid,
                           authority,authority_pin,signatures)
        replica.handoff._separate(path,config["publication_inputs"])
        if signing_key.public_key().public_bytes_raw().hex()!=roster["keys"][sid]:
            raise ValueError("receiver signing key mismatch")
        conn=receiver._open(path,False)
        pending,used,completed=receiver._scan(conn,head,count,parent,config,roster,roster_pin,
                                             endpoints,policy_pin,sid)
        if (pending is not None or not completed or not remote._hex(reconciliation_nonce)
                or reconciliation_nonce in used|upstream):
            raise ValueError("pending journal or invalid reconciliation challenge")
        found=None
        reserve=None
        for seq,raw,digest in conn.execute(
                "SELECT seq,CASE WHEN length(raw)<=14680064 THEN raw ELSE NULL END,digest "
                "FROM quarantine_receiver ORDER BY seq"):
            row=json.loads(raw)
            if row["kind"]=="reserve":
                reserve=(digest,row)
            elif row["kind"]=="complete":
                if registry._canonical(reserve[1])==registry._canonical(event):
                    if found is not None:
                        raise ValueError("ambiguous receipt")
                    found=(reserve,row)
                reserve=None
            else:
                reserve=None
        if found is None:
            raise ValueError("no completed matching reservation")
        reserve,completion=found
        att=receiver._complete(completion,reserve,parent,config,roster,policy_pin,sid,True)
        receipt={"claim":distribution._claim(sid,event["reservation"],config,policy_pin),
                 "signature":completion["receipt_signature"]}
        claim=_reconciliation_claim(event,completion,att,head,count,policy_pin,
                                    authority_pin,reconciliation_nonce)
        signature=signing_key.sign(RECONCILE_DOMAIN+registry._canonical(claim)).hex()
        return _deny("original receipt reconciled hold",sender_reservation_authorization_valid=True,
                     original_receipt_reconciled=True,receiver_reconciliation_valid=True,
                     receiver_journal_valid=True,receiver_pair_audited=True,
                     local_enforcement_attestation_valid=True,handoff_quarantine_active=True,
                     temporal_quarantine_active=True,receipt_bytes=registry._canonical(receipt),
                     enforcement_attestation=att,completion=completion,
                     reconciliation_claim=claim,reconciliation_signature=signature)
    except ERRORS:
        return _deny("receipt reconciliation denied")
    finally:
        if conn is not None:
            conn.close()


def verify_reconciled_receipt(event,config,roster,roster_pin,endpoints,policy_pin,sid,
        authority,authority_pin,signatures,expected_receiver_head,expected_receiver_count,
        expected_nonce,response):
    """Verify exact response bindings; remote local enforcement is still a signed claim."""
    try:
        event,config,roster,endpoints,authority,signatures,response=copy.deepcopy(
            (event,config,roster,endpoints,authority,signatures,response))
        _,used=_verify(event,config,roster,roster_pin,endpoints,policy_pin,sid,
                       authority,authority_pin,signatures)
        if (not remote._hex(expected_receiver_head) or type(expected_receiver_count) is not int
                or not 2<=expected_receiver_count<=receiver.MAX_EVENTS
                or not remote._hex(expected_nonce) or expected_nonce in used
                or type(response) is not dict or set(response)!={"receipt_bytes","enforcement_attestation",
                   "completion","reconciliation_claim","reconciliation_signature"}):
            raise ValueError("invalid reconciliation pins")
        c=response["completion"]
        att=response["enforcement_attestation"]
        if (type(c) is not dict or set(c)!={"kind","reservation_sha256","directory",
                "receipt_signature","attestation_signature"} or c["kind"]!="complete"
                or not remote._hex(c["reservation_sha256"]) or type(c["directory"]) is not str
                or not receiver.DIRECTORY.fullmatch(c["directory"])):
            raise ValueError("invalid committed completion envelope")
        expected_att=receiver._attestation(event,c["reservation_sha256"],c["directory"],config,policy_pin,sid)
        if registry._canonical(att)!=registry._canonical(expected_att):
            raise ValueError("enforcement statement mismatch")
        sig=distribution._response(sid,event["reservation"],config,policy_pin,roster,response["receipt_bytes"])
        if sig!=c["receipt_signature"]:
            raise ValueError("original receipt mismatch")
        claim=_reconciliation_claim(event,c,att,expected_receiver_head,expected_receiver_count,
                                    policy_pin,authority_pin,expected_nonce)
        if registry._canonical(claim)!=registry._canonical(response["reconciliation_claim"]):
            raise ValueError("reconciliation response binding mismatch")
        key=remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(roster["keys"][sid]))
        for domain,body,sig in ((receiver.ATTEST_DOMAIN,att,c["attestation_signature"]),
                               (RECONCILE_DOMAIN,claim,response["reconciliation_signature"])):
            if type(sig) is not str or not registry.HEX128.fullmatch(sig):
                raise ValueError("invalid signature encoding")
            key.verify(bytes.fromhex(sig),domain+registry._canonical(body))
        return _deny("reconciled signed receipt claims verified hold",
                     sender_reservation_authorization_valid=True,receiver_reconciliation_valid=True,
                     handoff_quarantine_active=True,temporal_quarantine_active=True)
    except ERRORS:
        return _deny("reconciled receipt verification denied")
