#!/usr/bin/env python3
"""v7.2 durable recovery checkpoint publication claims; no admission."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("recovery_succession_v71",
    Path(__file__).with_name("rfc3161_historical_recovery_attestation_succession.py"))
succession=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(succession)
base,remote,registry,evidence=succession.base,succession.remote,succession.registry,succession.evidence
DOMAIN=b"PALACO-RECOVERY-PUBLICATION-LEDGER-V7.2\x00"
ROSTER_DOMAIN=b"PALACO-RECOVERY-PUBLICATION-ROSTER-V7.2\x00"
PUBLICATION_DOMAIN=b"PALACO-RECOVERY-PUBLICATION-CLAIM-V7.2\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,2*1024*1024
CHECKPOINT_FIELDS={"transitions","terminal_roster_pin","terminal_chain_pin","expected_revision",
    "checkpoint_roster","checkpoint_roster_pin","checkpoint_nonce","checkpoint_signatures",
    "expected_checkpoint_pin"}
SCHEMA="""CREATE TABLE IF NOT EXISTS recovery_publications(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS recovery_publications_no_update BEFORE UPDATE ON recovery_publications
    BEGIN SELECT RAISE(ABORT, 'immutable recovery publication'); END;
    CREATE TRIGGER IF NOT EXISTS recovery_publications_no_delete BEFORE DELETE ON recovery_publications
    BEGIN SELECT RAISE(ABORT, 'immutable recovery publication'); END;"""


def _deny(reason,**fields):
    return {**succession._deny(reason),"recovery_publication_ledger_valid":False,
            "recovery_publication_claim_recorded":False,"recovery_history_conflict":False,
            "recovery_publication_frozen":False,"external_publication_proven":False,**fields}


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _open(path,write):
    if write:
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            return conn
        except BaseException:
            conn.close()
            raise
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,
                         isolation_level=None,timeout=5)
    conn.execute("BEGIN")
    return conn


def _claim(context,checkpoint,roster_pin,head,count,nonce):
    return {"schema_version":"7.2.0","origin":context,
            "checkpoint_sha256":checkpoint["expected_checkpoint_pin"],
            "checkpoint_envelope_sha256":hashlib.sha256(registry._canonical(checkpoint)).hexdigest(),
            "publication_roster_sha256":roster_pin,"previous_publication_sha256":head,
            "previous_publication_count":count,"challenge_sha256":nonce}


def _check(event,origin,checkpoint_pin,pub_roster,pub_pin,head,count,
           prior,publication_nonces,transition_nonces,frozen):
    if frozen or type(event) is not dict or set(event)!={"checkpoint","claim","signatures"}:
        raise ValueError("publication frozen or invalid envelope")
    context,genesis,initial,state,upstream=origin
    cp=event["checkpoint"]
    if (type(cp) is not dict or set(cp)!=CHECKPOINT_FIELDS
            or cp["checkpoint_roster_pin"]!=checkpoint_pin
            or remote._digest(succession.CHECKPOINT_ROSTER_DOMAIN,cp["checkpoint_roster"])!=checkpoint_pin):
        raise ValueError("checkpoint policy substitution")
    old,terminal,_=succession._history(context,genesis,initial,state,set(upstream),
        cp["transitions"],cp["terminal_roster_pin"],cp["terminal_chain_pin"],cp["expected_revision"])
    transitions={entry["nonce"] for entry in cp["transitions"]}
    if transitions.intersection(publication_nonces):
        raise ValueError("transition reuses earlier publication or checkpoint challenge")
    cpn=cp["checkpoint_nonce"]
    nonce=event["claim"]["challenge_sha256"]
    forbidden=upstream|publication_nonces|transition_nonces|transitions
    if (not remote._hex(cpn) or not remote._hex(nonce) or cpn==nonce
            or cpn in forbidden or nonce in forbidden):
        raise ValueError("publication or checkpoint nonce replay")
    ids=state["ids"]|set(old["members"])
    keys=state["keys"]|{m["key"] for m in old["members"].values()}
    orgs=state["orgs"]|{m["organization"] for m in old["members"].values()}
    roster=cp["checkpoint_roster"]
    if set(roster["keys"]).intersection(ids):
        raise ValueError("checkpoint role collision")
    claim=succession._checkpoint(context,old,terminal,checkpoint_pin,cpn)
    if remote._digest(succession.CHECKPOINT_DOMAIN,claim)!=cp["expected_checkpoint_pin"]:
        raise ValueError("checkpoint digest mismatch")
    evidence._quorum(roster,cp["checkpoint_signatures"],succession.CHECKPOINT_DOMAIN,
                     registry._canonical(claim),keys,orgs)
    ids.update(roster["keys"])
    keys.update(roster["keys"].values())
    orgs.update(roster["organizations"].values())
    if (set(pub_roster["keys"]).intersection(ids)
            or event["claim"]!=_claim(context,cp,pub_pin,head,count,nonce)):
        raise ValueError("publication role or binding mismatch")
    evidence._quorum(pub_roster,event["signatures"],PUBLICATION_DOMAIN,
                     registry._canonical(event["claim"]),keys,orgs)
    # Compare exact signed chain prefixes. A new checkpoint of the same chain is
    # not a fork. A different signed transition at the same revision is.
    heads=[initial]
    for entry in cp["transitions"]:
        heads.append(succession._next(heads[-1],entry))
    divergence=None
    for earlier in prior:
        for index in range(1,min(len(earlier),len(heads))):
            if earlier[index]!=heads[index]:
                divergence=index+1 if divergence is None else min(divergence,index+1)
                break
    if divergence is None and prior and len(heads)<max(map(len,prior)):
        raise ValueError("stale recovery history")
    prior.append(tuple(heads))
    publication_nonces.update((cpn,nonce))
    transition_nonces.update(transitions)
    return divergence


def _scan(conn,head,count,origin,checkpoint_pin,pub_roster,pub_pin):
    if (not all(remote._hex(x) for x in (head,checkpoint_pin,pub_pin))
            or type(count) is not int or not 0<=count<=MAX_EVENTS
            or remote._digest(ROSTER_DOMAIN,pub_roster)!=pub_pin):
        raise ValueError("invalid externally anchored publication policy")
    previous,actual,divergence=GENESIS,0,None
    prior,nonces,transitions=[],set(),set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=2097152 "
            "THEN raw ELSE NULL END,digest FROM recovery_publications ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous
                or type(raw) is not bytes or not 1<=size<=MAX_BYTES
                or _hash(previous,seq,raw)!=digest):
            raise ValueError("publication history integrity mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical publication")
        divergence=_check(event,origin,checkpoint_pin,pub_roster,pub_pin,previous,actual,
                          prior,nonces,transitions,divergence is not None)
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("external publication anchor mismatch")
    return prior,nonces,transitions,divergence


def _origin(path,attestation_inputs):
    for other in (attestation_inputs["path"],attestation_inputs["recovery_inputs"]["journal_path"],
                  attestation_inputs["recovery_inputs"]["destination"]):
        evidence._separate(path,other)
    return succession._origin(attestation_inputs)


def record_recovery_checkpoint_publication(path,head,count,attestation_inputs,
        checkpoint_inputs,checkpoint_roster_pin,publication_roster,publication_roster_pin,
        publication_nonce,publication_signatures):
    conn=None
    try:
        att,cp,roster,sigs=copy.deepcopy((attestation_inputs,checkpoint_inputs,
                                        publication_roster,publication_signatures))
        origin=_origin(path,att)
        event={"checkpoint":cp,"claim":_claim(origin[0],cp,publication_roster_pin,head,count,
                                            publication_nonce),"signatures":sigs}
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("publication capacity")
        conn=_open(path,True)
        prior,nonces,transitions,divergence=_scan(conn,head,count,origin,checkpoint_roster_pin,
                                                roster,publication_roster_pin)
        if divergence is not None:
            return _deny("conflicting history blocks publication",recovery_history_conflict=True,
                         recovery_publication_frozen=True,temporal_quarantine_active=True)
        if count>=MAX_EVENTS:
            raise ValueError("publication capacity")
        divergence=_check(event,origin,checkpoint_roster_pin,roster,publication_roster_pin,
                          head,count,prior,nonces,transitions,False)
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO recovery_publications VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("recovery publication claim recorded hold",recovery_publication_ledger_valid=True,
                     recovery_publication_claim_recorded=True,independent_recovery_checkpoint_valid=True,
                     recovery_history_conflict=divergence is not None,
                     recovery_publication_frozen=divergence is not None,
                     temporal_quarantine_active=origin[0]["temporal_quarantine_active"] or divergence is not None,
                     divergence_revision=divergence,publication_head_sha256=terminal,
                     publication_event_count=count+1)
    except base.retrieval.ERRORS:
        return _deny("recovery checkpoint publication denied")
    finally:
        if conn is not None:
            conn.close()


def audit_recovery_checkpoint_publications(path,head,count,attestation_inputs,
        checkpoint_roster_pin,publication_roster,publication_roster_pin):
    conn=None
    try:
        att,roster=copy.deepcopy((attestation_inputs,publication_roster))
        origin=_origin(path,att)
        if type(count) is not int or count<1:
            raise ValueError("no published claims")
        conn=_open(path,False)
        _,nonces,transitions,divergence=_scan(conn,head,count,origin,checkpoint_roster_pin,
                                            roster,publication_roster_pin)
        return _deny("historical recovery publication claims audited hold",
                     recovery_publication_ledger_valid=True,
                     recovery_history_conflict=divergence is not None,
                     recovery_publication_frozen=divergence is not None,
                     temporal_quarantine_active=origin[0]["temporal_quarantine_active"] or divergence is not None,
                     divergence_revision=divergence,publication_head_sha256=head,
                     publication_event_count=count,consumed_publication_checkpoint_nonces=len(nonces),
                     historical_transition_nonce_count=len(transitions))
    except base.retrieval.ERRORS:
        return _deny("recovery publication audit denied")
    finally:
        if conn is not None:
            conn.close()
