#!/usr/bin/env python3
"""v6.5 restricted dual TSA anchoring and independent time roster review."""
import copy
import hashlib
import importlib.util
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization


def _load(name, filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(filename))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ledger=_load("temporal_ledger_v64","rfc3161_durable_constitutional_succession.py")
tsa=_load("tsa_policy_v36","rfc3161_tsa_time_policy_review.py")
authority=ledger.history.roles.writer.authority
remote,registry,evidence=ledger.remote,ledger.registry,ledger.evidence
DOMAIN=b"PALACO-CONSTITUTIONAL-TSA-IMPRINT-V6.5\x00"
POLICY_DOMAIN=b"PALACO-CONSTITUTIONAL-TSA-POLICY-V6.5\x00"
TIME_TRANSITION_DOMAIN=b"PALACO-TIME-ROSTER-REVIEW-V6.5\x00"
MAX_WINDOW=300


def _deny(reason,**fields):
    return {**ledger._deny(reason),"dual_tsa_anchor_review_valid":False,
            "time_roster_succession_review_valid":False,"rfc3161_validated":False,
            "external_time_anchor_published":False,**fields}


def _imprint(head,count,genesis_policy_pin,genesis_trust_pin,time_roster_pin,
             terminal_state,terminal_chain,policy_pin,start,end,nonce):
    statement={"schema_version":"6.5.0","ledger_head_sha256":head,"ledger_event_count":count,
               "genesis_policy_sha256":genesis_policy_pin,"genesis_trust_sha256":genesis_trust_pin,
               "time_roster_sha256":time_roster_pin,"terminal_state_sha256":terminal_state,
               "terminal_chain_sha256":terminal_chain,"tsa_policy_sha256":policy_pin,
               "window_start_unix":start,"window_end_unix":end,"challenge_sha256":nonce}
    return remote._digest(DOMAIN,statement)


def _spki(cert):
    return hashlib.sha256(cert.public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _validate_policy(policy,pin):
    if (type(policy) is not dict or len(policy)!=2 or not remote._hex(pin)
            or remote._digest(POLICY_DOMAIN,policy)!=pin):
        raise ValueError("invalid pinned dual TSA policy")
    seen={k:set() for k in ("organization","root_sha256","leaf_sha256","root_spki","leaf_spki")}
    all_keys=set()
    for sid,p in policy.items():
        if (type(sid) is not str or not registry.ID.fullmatch(sid)
                or type(p) is not dict or set(p)!=set(seen)|{"oid"}
                or type(p["organization"]) is not str or not registry.ID.fullmatch(p["organization"])
                or any(not remote._hex(p[k]) for k in seen if k!="organization")
                or type(p["oid"]) is not str or not tsa.OID_DIGITS.fullmatch(p["oid"])):
            raise ValueError("invalid TSA policy member")
        arcs=p["oid"].split(".")
        if any(len(x)>10 or str(int(x))!=x for x in arcs):
            raise ValueError("noncanonical policy OID")
        # Existing restricted OID parser handles only single-octet first subidentifier.
        first,second=int(arcs[0]),int(arcs[1])
        if first not in (0,1,2) or (first<2 and second>39) or first*40+second>=128:
            raise ValueError("unsupported policy OID profile")
        for k,values in seen.items():
            if p[k] in values:
                raise ValueError("shared TSA identity")
            values.add(p[k])
        for k in ("root_spki","leaf_spki"):
            if p[k] in all_keys:
                raise ValueError("shared TSA key")
            all_keys.add(p[k])


def _verify_snapshot(h,used,last_time,head,count,genesis_policy_pin,genesis_trust_pin,
        time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin,
        start_unix,end_unix,challenge,tsa_evidence):
    """Internal shared review; caller has fully replayed an authenticated snapshot."""
    _validate_policy(tsa_policy,expected_tsa_policy_pin)
    if (not remote._hex(challenge) or type(start_unix) is not int or type(end_unix) is not int
            or not 1<=start_unix<=end_unix<=ledger.MAX_UNIX
            or end_unix-start_unix>MAX_WINDOW or type(tsa_evidence) is not dict
            or set(tsa_evidence)!=set(tsa_policy)):
        return _deny("invalid-independent-temporal-window")
    if h is None or challenge in used or start_unix<last_time:
        return _deny("unverified-ledger-or-temporal-rollback")
    states,_,_=ledger.history._history(**h)
    members=states[len(states)]["members"]
    forbidden_orgs={m["organization"] for m in members.values()}|set(time_roster["organizations"].values())
    forbidden_ids=set(members)|set(time_roster["keys"])
    imprint=_imprint(head,count,genesis_policy_pin,genesis_trust_pin,time_roster_pin,
                     h["expected_terminal_state_sha256"],h["expected_terminal_chain_sha256"],
                     expected_tsa_policy_pin,start_unix,end_unix,challenge)
    times={}
    for sid,p in tsa_policy.items():
        if sid in forbidden_ids or p["organization"] in forbidden_orgs:
            return _deny("TSA role overlap")
        item=tsa_evidence[sid]
        if type(item) is not dict or set(item)!={"gate","ocsp_der","ocsp_pin"}:
            return _deny("invalid TSA evidence")
        gate=item["gate"]
        if (gate["expected_imprint_sha256"]!=imprint
                or gate["expected_trust_root_sha256"]!=p["root_sha256"]
                or gate["expected_tsa_certificate_sha256"]!=p["leaf_sha256"]):
            return _deny("TSA imprint or certificate pin mismatch")
        checked=tsa.binding.ocsp.verify_pinned_issuer_ocsp_and_crl(gate,item["ocsp_der"],item["ocsp_pin"])
        if not checked["ocsp_crl_consistent"]:
            return _deny("TSA certificate or revocation evidence denied")
        root=x509.load_der_x509_certificate(gate["trust_root_der"])
        leaf=x509.load_der_x509_certificate(gate["tsa_certificate_der"])
        if _spki(root)!=p["root_spki"] or _spki(leaf)!=p["leaf_spki"]:
            return _deny("TSA SPKI substitution")
        oid,raw_time=tsa._tstinfo_policy_and_time(gate["raw_response"])
        dt=datetime.strptime(raw_time,"%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        claimed=int(dt.timestamp())
        if (oid!=p["oid"] or not start_unix<=claimed<=end_unix
                or gate["externally_pinned_evaluation_unix"]!=claimed
                or not root.not_valid_before_utc<=dt<=root.not_valid_after_utc
                or not leaf.not_valid_before_utc<=dt<=leaf.not_valid_after_utc):
            return _deny("TSA claimed time or OID mismatch")
        times[sid]=claimed
    return _deny("dual-TSA-profile-reviewed-no-trusted-UTC-or-release",
                 dual_tsa_anchor_review_valid=True,succession_ledger_valid=True,
                 claimed_tsa_times_unix=times,message_imprint_sha256=imprint,
                 reviewed_ledger_head_sha256=head)


def verify_dual_constitutional_temporal_anchor(path,head,count,genesis_policy_pin,
        genesis_trust_pin,time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin,
        start_unix,end_unix,challenge,tsa_evidence):
    """Review two exact RFC3161-profile imprints; independent pins are prerequisites."""
    conn=None
    try:
        time_roster,tsa_policy,tsa_evidence=copy.deepcopy((time_roster,tsa_policy,tsa_evidence))
        _validate_policy(tsa_policy,expected_tsa_policy_pin)
        if (not remote._hex(challenge) or type(start_unix) is not int or type(end_unix) is not int
                or not 1<=start_unix<=end_unix<=ledger.MAX_UNIX
                or end_unix-start_unix>MAX_WINDOW or type(tsa_evidence) is not dict
                or set(tsa_evidence)!=set(tsa_policy)):
            return _deny("invalid-independent-temporal-window")
        conn=ledger._open(path,False)
        h,used,last_time=ledger._scan(conn,head,count,genesis_policy_pin,genesis_trust_pin,
                                     time_roster,time_roster_pin)
        return _verify_snapshot(h,used,last_time,head,count,genesis_policy_pin,genesis_trust_pin,
            time_roster,time_roster_pin,tsa_policy,expected_tsa_policy_pin,
            start_unix,end_unix,challenge,tsa_evidence)
    except evidence.ERRORS:
        return _deny("invalid-constitutional-TSA-evidence")
    finally:
        if conn is not None:
            conn.close()


def verify_time_roster_successor(path,head,count,genesis_policy_pin,genesis_trust_pin,
        time_roster,time_roster_pin,previous,successor,previous_pin,successor_pin,
        challenge,old_signatures,new_signatures,governance_signatures,auditor_signatures):
    """Review first time-roster successor; old ledger remains bound to its original roster."""
    conn=None
    try:
        previous,successor,time_roster=copy.deepcopy((previous,successor,time_roster))
        conn=ledger._open(path,False)
        h,used,_=ledger._scan(conn,head,count,genesis_policy_pin,genesis_trust_pin,
                              time_roster,time_roster_pin)
        if h is None or challenge in used or previous["revision"]!=1 or previous["previous_sha256"]!="0"*64:
            return _deny("invalid historical time roster origin")
        expected={"keys":{sid:m["key"] for sid,m in previous["members"].items()},
                  "organizations":{sid:m["organization"] for sid,m in previous["members"].items()},
                  "revoked":previous["revoked"]}
        if expected!=time_roster or not authority.verify_historical_archive_roster_succession(
                previous,successor,previous_pin,successor_pin,challenge,old_signatures,new_signatures
                )["roster_succession_valid"]:
            return _deny("invalid time roster succession")
        states,_,_=ledger.history._history(**h)
        terminal=states[len(states)]
        members=terminal["members"]
        for sid,m in successor["members"].items():
            if (sid in members or m["key"] in {v["key"] for v in members.values()}
                    or m["organization"] in {v["organization"] for v in members.values()}):
                return _deny("historical time role collision")
        statement={"schema_version":"6.5.0","ledger_head_sha256":head,
                   "ledger_event_count":count,"original_time_roster_sha256":time_roster_pin,
                   "previous_roster_sha256":previous_pin,"successor_roster_sha256":successor_pin,
                   "challenge_sha256":challenge}
        raw=registry._canonical(statement)
        for role,sigs in (("governance",governance_signatures),("auditor",auditor_signatures)):
            evidence._quorum(ledger.history._active(terminal,role),sigs,TIME_TRANSITION_DOMAIN,raw)
        return _deny("time-roster-successor-reviewed-not-activated",
                     time_roster_succession_review_valid=True,succession_ledger_valid=True,
                     successor_time_roster_sha256=successor_pin,successor_revision=successor["revision"])
    except evidence.ERRORS:
        return _deny("invalid-time-roster-successor")
    finally:
        if conn is not None:
            conn.close()
