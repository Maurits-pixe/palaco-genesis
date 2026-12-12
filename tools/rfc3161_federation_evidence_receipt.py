#!/usr/bin/env python3
"""v9.5 offline addressed federation evidence and durable signed receipt."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("continuity_v94",
    Path(__file__).with_name("rfc3161_authority_federation_continuity.py"))
continuity=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(continuity)
remote,registry,evidence=continuity.remote,continuity.registry,continuity.evidence
rotation=continuity.rotation
ERRORS=continuity.ERRORS
DOMAIN=b"PALACO-FEDERATION-EVIDENCE-RECEIPT-V9.5\x00"
PACKAGE_DOMAIN=b"PALACO-FEDERATION-EVIDENCE-PACKAGE-V9.5\x00"
SENDER_DOMAIN=b"PALACO-FEDERATION-DISTRIBUTORS-V9.5\x00"
RECEIVER_DOMAIN=b"PALACO-FEDERATION-RECIPIENTS-V9.5\x00"
CLAIM_DOMAIN=b"PALACO-FEDERATION-DISTRIBUTION-CLAIM-V9.5\x00"
RECEIPT_DOMAIN=b"PALACO-FEDERATION-RECEIPT-CLAIM-V9.5\x00"
MAX_PACKAGE,MAX_RECEIPT=576*1024,640*1024
TABLE="CREATE TABLE federation_receipt(seq INTEGER PRIMARY KEY CHECK(seq=1), raw BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)"
FENCES={op:"CREATE TRIGGER federation_receipt_no_"+op.lower()+" BEFORE "+op+
        " ON federation_receipt BEGIN SELECT RAISE(ABORT, 'sealed federation receipt'); END"
        for op in ("INSERT","UPDATE","DELETE")}


def _deny(reason,**fields):
    return {**continuity._deny(reason),"distribution_claim_prepared":False,
            "receipt_claim_prepared":False,"federation_package_valid":False,
            "federation_receipt_valid":False,"federation_receipt_recorded":False,
            "external_delivery_proven":False,"operational_revocation_enforced":False,**fields}


def _address(recipient):
    if (type(recipient) is not dict or set(recipient)!={"mundo","citadel"}
            or type(recipient["mundo"]) is not int or not 1<=recipient["mundo"]<=4444
            or type(recipient["citadel"]) is not int or not 1<=recipient["citadel"]<=5):
        raise ValueError("invalid addressed recipient")


def _separate(path,sources):
    if type(sources) is not dict or not 1<=len(sources)<=continuity.MAX_EVENTS:
        raise ValueError("invalid source descriptors")
    for s in sources.values():
        evidence._separate(path,s["path"])
        continuity.federation._separate(path,s["left"],s["right"])


def _capture(path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin):
    _separate(path,sources)
    conn=continuity._open(path,False)
    try:
        # Capture one bounded canonical snapshot; receiving replay verifies it.
        if type(count) is not int or not 1<=count<=continuity.MAX_EVENTS or not remote._hex(head):
            raise ValueError("invalid continuity anchor")
        continuity._schema(conn)
        events=[]
        previous=continuity.GENESIS
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=131072 THEN raw ELSE NULL END,digest "
                "FROM federation_continuity ORDER BY seq"):
            if (len(events)>=continuity.MAX_EVENTS or seq!=len(events)+1 or prev!=previous
                    or type(raw) is not bytes or not 1<=len(raw)<=continuity.MAX_BYTES
                    or continuity._hash(previous,seq,raw)!=digest):
                raise ValueError("continuity snapshot mismatch")
            event=json.loads(raw)
            if registry._canonical(event)!=raw:
                raise ValueError("noncanonical source event")
            events.append(event)
            previous=digest
        if previous!=head or len(events)!=count:
            raise ValueError("independent terminal mismatch")
        return {"head":head,"count":count,"events":events}
    finally:
        conn.close()


def _replay(snapshot,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin):
    _separate(path,sources)
    if (type(snapshot) is not dict or set(snapshot)!={"head","count","events"}
            or type(count) is not int or not 1<=count<=continuity.MAX_EVENTS
            or not remote._hex(head) or type(snapshot["count"]) is not int
            or snapshot["count"]!=count or snapshot["head"]!=head
            or type(snapshot["events"]) is not list or len(snapshot["events"])!=count):
        raise ValueError("invalid pinned snapshot")
    state=continuity._state()
    previous=continuity.GENESIS
    for seq,event in enumerate(snapshot["events"],1):
        raw=registry._canonical(event)
        if not 1<=len(raw)<=continuity.MAX_BYTES:
            raise ValueError("snapshot capacity")
        state=continuity._check(event,state,path,sources,witnesses,witness_pin,
                                overseers,overseer_pin,previous,seq-1)
        previous=continuity._hash(previous,seq,raw)
    if previous!=head or not state["frozen"]:
        raise ValueError("no verified frozen conflict at pinned anchor")
    state["ids"].update(overseers["keys"])
    state["ids"].update(overseers["revoked"])
    state["keys"].update(overseers["keys"].values())
    state["orgs"].update(overseers["organizations"].values())
    return state


def _role(roster,pin,domain,state):
    ids,keys,orgs=rotation._roster(roster)
    if (not remote._hex(pin) or remote._digest(domain,roster)!=pin
            or (ids|set(roster["revoked"])).intersection(state["ids"])
            or keys.intersection(state["keys"]) or orgs.intersection(state["orgs"])):
        raise ValueError("independent addressed role required")
    state["ids"].update(ids|set(roster["revoked"]))
    state["keys"].update(keys)
    state["orgs"].update(orgs)


def _nonce(state,nonce):
    if not remote._hex(nonce) or nonce in state["upstream"]|state["checkpoint_nonces"]|state["continuity_nonces"]:
        raise ValueError("challenge replay")


def _distribution(snapshot,state,recipient,sender_pin,receiver_pin,nonce):
    _address(recipient)
    _nonce(state,nonce)
    return {"schema_version":"9.5.0","snapshot_sha256":remote._digest(PACKAGE_DOMAIN,snapshot),
            "continuity_head_sha256":snapshot["head"],"continuity_event_count":snapshot["count"],
            "handoff_sha256":state["policy"][0],"policy_sha256":state["policy"][1],
            "federation_roster_sha256":state["policy"][2],"recipient":recipient,
            "sender_roster_sha256":sender_pin,"receiver_roster_sha256":receiver_pin,
            "historical_rotation_conflict":state["fork"],"historical_review_divergence":state["divergence"],
            "retirement_sha256":hashlib.sha256(registry._canonical(
                {k:sorted(state[k]) for k in ("retired_ids","retired_keys","retired_organizations")})).hexdigest(),
            "challenge_sha256":nonce,"quarantine_required":True,"authorization_granted":False}


def prepare_distribution(path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin,
                         recipient,senders,sender_pin,receivers,receiver_pin,nonce):
    try:
        sources,witnesses,overseers,recipient,senders,receivers=copy.deepcopy(
            (sources,witnesses,overseers,recipient,senders,receivers))
        snapshot=_capture(path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
        state=_replay(snapshot,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
        _role(senders,sender_pin,SENDER_DOMAIN,state)
        _role(receivers,receiver_pin,RECEIVER_DOMAIN,state)
        claim=_distribution(snapshot,state,recipient,sender_pin,receiver_pin,nonce)
        if len(registry._canonical({"snapshot":snapshot,"claim":claim}))>MAX_PACKAGE:
            raise ValueError("package capacity")
        return _deny("distribution prepared hold",distribution_claim_prepared=True,
                     snapshot=snapshot,claim=claim)
    except ERRORS:
        return _deny("distribution preparation denied")


def _verify_package(package,path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin,
                    recipient,senders,sender_pin,receivers,receiver_pin):
    if type(package) is not dict or set(package)!={"snapshot","claim","signatures"}:
        raise ValueError("invalid distribution package")
    raw=registry._canonical(package)
    if not 1<=len(raw)<=MAX_PACKAGE:
        raise ValueError("package capacity")
    state=_replay(package["snapshot"],path,head,count,sources,witnesses,witness_pin,overseers,overseer_pin)
    _role(senders,sender_pin,SENDER_DOMAIN,state)
    _role(receivers,receiver_pin,RECEIVER_DOMAIN,state)
    c=_distribution(package["snapshot"],state,recipient,sender_pin,receiver_pin,package["claim"]["challenge_sha256"])
    if registry._canonical(package["claim"])!=registry._canonical(c):
        raise ValueError("addressed distribution claim mismatch")
    evidence._quorum(senders,package["signatures"],CLAIM_DOMAIN,registry._canonical(c))
    return hashlib.sha256(PACKAGE_DOMAIN+raw).hexdigest(),state


def _receipt(package,pin,state,recipient,receiver_pin,nonce):
    _nonce(state,nonce)
    if nonce==package["claim"]["challenge_sha256"]:
        raise ValueError("distribution challenge reused")
    return {"schema_version":"9.5.0","package_sha256":pin,"recipient":recipient,
            "continuity_head_sha256":package["claim"]["continuity_head_sha256"],
            "continuity_event_count":package["claim"]["continuity_event_count"],
            "receiver_roster_sha256":receiver_pin,"retirement_sha256":package["claim"]["retirement_sha256"],
            "distribution_challenge_sha256":package["claim"]["challenge_sha256"],
            "challenge_sha256":nonce,"federation_conflict_frozen":True,
            "quarantine_required":True,"authorization_granted":False}


def _context(path,package,expected_package_pin,head,count,sources,witnesses,witness_pin,
             overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce):
    pin,state=_verify_package(package,path,head,count,sources,witnesses,witness_pin,overseers,
                             overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin)
    if not remote._hex(expected_package_pin) or pin!=expected_package_pin:
        raise ValueError("independent package pin mismatch")
    return _receipt(package,pin,state,recipient,receiver_pin,nonce)


def prepare_receipt(path,package,expected_package_pin,head,count,sources,witnesses,witness_pin,
                    overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce):
    try:
        package,sources,witnesses,overseers,recipient,senders,receivers=copy.deepcopy(
            (package,sources,witnesses,overseers,recipient,senders,receivers))
        c=_context(path,package,expected_package_pin,head,count,sources,witnesses,witness_pin,
                   overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce)
        return _deny("receipt prepared hold",receipt_claim_prepared=True,federation_package_valid=True,claim=c)
    except ERRORS:
        return _deny("receipt preparation denied")


def _schema(conn):
    actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    expected={"federation_receipt":TABLE}
    expected.update({"federation_receipt_no_"+op.lower():sql for op,sql in FENCES.items()})
    if actual!=expected:
        raise ValueError("receipt schema mismatch")


def record_receipt(path,package,expected_package_pin,head,count,sources,witnesses,witness_pin,
                   overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce,signatures):
    conn=None
    try:
        package,sources,witnesses,overseers,recipient,senders,receivers,signatures=copy.deepcopy(
            (package,sources,witnesses,overseers,recipient,senders,receivers,signatures))
        c=_context(path,package,expected_package_pin,head,count,sources,witnesses,witness_pin,
                   overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce)
        evidence._quorum(receivers,signatures,RECEIPT_DOMAIN,registry._canonical(c))
        raw=registry._canonical({"package":package,"claim":c,"signatures":signatures})
        if not 1<=len(raw)<=MAX_RECEIPT:
            raise ValueError("receipt capacity")
        digest=hashlib.sha256(DOMAIN+raw).hexdigest()
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("receipt already initialized")
        conn.execute(TABLE)
        conn.execute("INSERT INTO federation_receipt VALUES (1,?,?)",(raw,digest))
        for sql in FENCES.values():
            conn.execute(sql)
        _schema(conn)
        conn.execute("COMMIT")
        return _deny("addressed receipt sealed hold",federation_package_valid=True,
                     federation_receipt_valid=True,federation_receipt_recorded=True,
                     receipt_sha256=digest,federation_conflict_frozen=True,handoff_quarantine_active=True)
    except ERRORS:
        return _deny("receipt commit unconfirmed")
    finally:
        if conn is not None:
            conn.close()


def audit_receipt(path,expected_receipt_pin,expected_package_pin,head,count,sources,witnesses,witness_pin,
                  overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce):
    conn=None
    try:
        sources,witnesses,overseers,recipient,senders,receivers=copy.deepcopy(
            (sources,witnesses,overseers,recipient,senders,receivers))
        _separate(path,sources)
        conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,isolation_level=None)
        conn.execute("BEGIN")
        _schema(conn)
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=655360 THEN raw ELSE NULL END,digest "
                          "FROM federation_receipt LIMIT 2").fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not bytes:
            raise ValueError("invalid receipt row")
        _,raw,digest=rows[0]
        if (not remote._hex(expected_receipt_pin) or digest!=expected_receipt_pin
                or hashlib.sha256(DOMAIN+raw).hexdigest()!=digest):
            raise ValueError("independent receipt pin mismatch")
        e=json.loads(raw)
        if type(e) is not dict or set(e)!={"package","claim","signatures"} or registry._canonical(e)!=raw:
            raise ValueError("invalid receipt envelope")
        c=_context(path,e["package"],expected_package_pin,head,count,sources,witnesses,witness_pin,
                   overseers,overseer_pin,recipient,senders,sender_pin,receivers,receiver_pin,nonce)
        if registry._canonical(e["claim"])!=registry._canonical(c):
            raise ValueError("receipt claim mismatch")
        evidence._quorum(receivers,e["signatures"],RECEIPT_DOMAIN,registry._canonical(c))
        return _deny("addressed receipt audited hold",federation_package_valid=True,
                     federation_receipt_valid=True,receipt_sha256=digest,
                     federation_conflict_frozen=True,handoff_quarantine_active=True)
    except ERRORS:
        return _deny("receipt audit denied")
    finally:
        if conn is not None:
            conn.close()
