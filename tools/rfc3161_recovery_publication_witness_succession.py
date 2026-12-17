#!/usr/bin/env python3
"""v7.3 durable publication witness handoff and independent anchor claims."""
import copy
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location("publication_v72",
    Path(__file__).with_name("rfc3161_durable_recovery_checkpoint_publication.py"))
publication=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publication)
succession,base,remote,registry,evidence=(publication.succession,publication.base,
    publication.remote,publication.registry,publication.evidence)
DOMAIN=b"PALACO-PUBLICATION-HANDOFF-LEDGER-V7.3\x00"
ROSTER_DOMAIN=b"PALACO-PUBLICATION-WITNESS-STATE-V7.3\x00"
ANCHOR_ROSTER_DOMAIN=b"PALACO-PUBLICATION-ANCHOR-WITNESSES-V7.3\x00"
TRANSITION_DOMAIN=b"PALACO-PUBLICATION-WITNESS-HANDOFF-V7.3\x00"
ANCHOR_DOMAIN=b"PALACO-PUBLICATION-HANDOFF-ANCHOR-V7.3\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=15,65536
SCHEMA="""CREATE TABLE IF NOT EXISTS publication_handoffs(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS publication_handoffs_no_update BEFORE UPDATE ON publication_handoffs
    BEGIN SELECT RAISE(ABORT, 'immutable publication handoff'); END;
    CREATE TRIGGER IF NOT EXISTS publication_handoffs_no_delete BEFORE DELETE ON publication_handoffs
    BEGIN SELECT RAISE(ABORT, 'immutable publication handoff'); END;"""


def _deny(reason,**fields):
    return {**publication._deny(reason),"publication_handoff_ledger_valid":False,
            "publication_witness_handoff_recorded":False,"independent_handoff_anchor_valid":False,
            "publication_witness_roster_activated":False,"external_anchor_published":False,**fields}


def _pin(roster):
    return remote._digest(ROSTER_DOMAIN,roster)


def _origin(inputs):
    a=inputs
    if (type(a) is not dict or set(a)!={"path","head","count","attestation_inputs",
          "checkpoint_roster_pin","publication_roster","publication_roster_pin"}
          or type(a["count"]) is not int or not 1<=a["count"]<=publication.MAX_EVENTS):
        raise ValueError("invalid pinned publication origin")
    origin=publication._origin(a["path"],a["attestation_inputs"])
    context,_,_,state,upstream=origin
    r=a["publication_roster"]
    if r["revoked"]!=[]:
        raise ValueError("clean publication genesis required")
    conn=publication._open(a["path"],False)
    try:
        _,nonces,transitions,divergence=publication._scan(conn,a["head"],a["count"],origin,
            a["checkpoint_roster_pin"],r,a["publication_roster_pin"])
        # Collect every historical member from every accepted branch, even forks.
        for (raw,) in conn.execute("SELECT raw FROM recovery_publications ORDER BY seq"):
            cp=json.loads(raw)["checkpoint"]
            for entry in cp["transitions"]:
                for sid,m in entry["successor"]["members"].items():
                    state["ids"].add(sid)
                    state["keys"].add(m["key"])
                    state["orgs"].add(m["organization"])
            cr=cp["checkpoint_roster"]
            state["ids"].update(cr["keys"])
            state["keys"].update(cr["keys"].values())
            state["orgs"].update(cr["organizations"].values())
    finally:
        conn.close()
    # Include original recovery witnesses even if all checkpoints are at genesis.
    original=origin[1]["members"]
    for sid,m in original.items():
        state["ids"].add(sid)
        state["keys"].add(m["key"])
        state["orgs"].add(m["organization"])
    genesis={"revision":1,"previous_sha256":"0"*64,"revoked":[],
             "members":{sid:{"key":key,"organization":r["organizations"][sid]}
                        for sid,key in r["keys"].items()}}
    _validate(genesis,state)
    claim={"schema_version":"7.3.0","origin":context,"publication_head_sha256":a["head"],
           "publication_event_count":a["count"],"checkpoint_roster_sha256":a["checkpoint_roster_pin"],
           "original_publication_roster_sha256":a["publication_roster_pin"],
           "genesis_witness_sha256":_pin(genesis),"conflict_revision":divergence,
           "temporal_quarantine_active":context["temporal_quarantine_active"] or divergence is not None}
    return claim,genesis,state,set(upstream)|nonces|transitions


def _validate(roster,state):
    succession.authority._validate_roster(roster)
    if not 2<=len(succession._active(roster)["keys"])<=8:
        raise ValueError("invalid active publication witness quorum")
    for sid,m in roster["members"].items():
        if sid in state["ids"] or m["key"] in state["keys"] or m["organization"] in state["orgs"]:
            raise ValueError("historical role overlap")


def _transition(context,old,new,head,count,nonce,anchor_pin):
    return {"schema_version":"7.3.0","origin":context,"previous_handoff_sha256":head,
            "previous_handoff_count":count,"previous_roster_sha256":_pin(old),
            "successor_roster_sha256":_pin(new),"previous_revision":old["revision"],
            "successor_revision":new["revision"],"challenge_sha256":nonce,
            "anchor_roster_sha256":anchor_pin}


def _anchor_claim(claim,old_sigs,new_sigs,nonce):
    return {"schema_version":"7.3.0","transition":claim,
            "transition_signatures_sha256":hashlib.sha256(registry._canonical(
                {"old":old_sigs,"new":new_sigs})).hexdigest(),"anchor_nonce_sha256":nonce}


def _check(event,context,old,state,used,head,count,anchor_roster,anchor_pin):
    if (type(event) is not dict or set(event)!={"successor","nonce","old_signatures",
                "new_signatures","anchor_nonce","anchor_signatures"}):
        raise ValueError("invalid handoff envelope")
    new,nonce,an=event["successor"],event["nonce"],event["anchor_nonce"]
    _validate(new,state)
    if (not all(remote._hex(x) for x in (nonce,an)) or nonce==an or nonce in used or an in used
            or new["revision"]!=old["revision"]+1 or new["previous_sha256"]!=_pin(old)
            or not set(old["revoked"]).issubset(new["revoked"])
            or any(new["members"].get(sid)!=m for sid,m in old["members"].items())
            or (old["members"]==new["members"] and old["revoked"]==new["revoked"])):
        raise ValueError("handoff rollback, alias or replay")
    claim=_transition(context,old,new,head,count,nonce,anchor_pin)
    raw=registry._canonical(claim)
    evidence._quorum(succession._active(old),event["old_signatures"],TRANSITION_DOMAIN,raw)
    evidence._quorum(succession._active(new),event["new_signatures"],TRANSITION_DOMAIN,raw)
    if set(anchor_roster["keys"]).intersection(state["ids"]|set(new["members"])):
        raise ValueError("anchor identity overlap")
    anchored=_anchor_claim(claim,event["old_signatures"],event["new_signatures"],an)
    evidence._quorum(anchor_roster,event["anchor_signatures"],ANCHOR_DOMAIN,
        registry._canonical(anchored),state["keys"]|{m["key"] for m in new["members"].values()},
        state["orgs"]|{m["organization"] for m in new["members"].values()})
    used.update((nonce,an))
    return new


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


def _scan(conn,head,count,origin,anchor_roster,anchor_pin):
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS
            or not remote._hex(anchor_pin) or remote._digest(ANCHOR_ROSTER_DOMAIN,anchor_roster)!=anchor_pin):
        raise ValueError("invalid external anchors")
    context,old,state,used=origin
    used=set(used)
    previous,actual=GENESIS,0
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=65536 "
            "THEN raw ELSE NULL END,digest FROM publication_handoffs ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous
                or type(raw) is not bytes or not 1<=size<=MAX_BYTES
                or _hash(previous,seq,raw)!=digest):
            raise ValueError("handoff chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical handoff")
        old=_check(event,context,old,state,used,previous,actual,anchor_roster,anchor_pin)
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("external handoff terminal mismatch")
    return old,used


def prepare_publication_handoff_origin(publication_inputs):
    try:
        context,genesis,_,_=_origin(copy.deepcopy(publication_inputs))
        return _deny("publication handoff origin reviewed hold",recovery_publication_ledger_valid=True,
                     origin=context,genesis_roster=genesis,
                     temporal_quarantine_active=context["temporal_quarantine_active"])
    except base.retrieval.ERRORS:
        return _deny("invalid publication handoff origin")


def _separate(path,a):
    for other in (a["path"],a["attestation_inputs"]["path"],
                  a["attestation_inputs"]["recovery_inputs"]["journal_path"],
                  a["attestation_inputs"]["recovery_inputs"]["destination"]):
        evidence._separate(path,other)


def record_publication_witness_handoff(path,head,count,publication_inputs,anchor_roster,
        anchor_roster_pin,expected_current_roster_pin,event):
    conn=None
    try:
        a,ar,event=copy.deepcopy((publication_inputs,anchor_roster,event))
        _separate(path,a)
        origin=_origin(a)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("handoff exceeds budget")
        conn=_open(path,True)
        old,used=_scan(conn,head,count,origin,ar,anchor_roster_pin)
        if _pin(old)!=expected_current_roster_pin or count>=MAX_EVENTS:
            raise ValueError("stale current roster or capacity")
        new=_check(event,origin[0],old,origin[2],used,head,count,ar,anchor_roster_pin)
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO publication_handoffs VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("publication witness handoff recorded hold",publication_handoff_ledger_valid=True,
                     publication_witness_handoff_recorded=True,independent_handoff_anchor_valid=True,
                     temporal_quarantine_active=origin[0]["temporal_quarantine_active"],
                     recovery_publication_frozen=origin[0]["conflict_revision"] is not None,
                     handoff_head_sha256=terminal,handoff_event_count=count+1,
                     terminal_roster_sha256=_pin(new),terminal_revision=new["revision"],
                     revoked_witness_ids=new["revoked"])
    except base.retrieval.ERRORS:
        return _deny("publication witness handoff denied")
    finally:
        if conn is not None:
            conn.close()


def audit_publication_witness_handoffs(path,head,count,publication_inputs,anchor_roster,
        anchor_roster_pin,expected_current_roster_pin):
    conn=None
    try:
        a,ar=copy.deepcopy((publication_inputs,anchor_roster))
        _separate(path,a)
        origin=_origin(a)
        if type(count) is not int or count<1:
            raise ValueError("no registered handoff")
        conn=_open(path,False)
        old,used=_scan(conn,head,count,origin,ar,anchor_roster_pin)
        if _pin(old)!=expected_current_roster_pin:
            raise ValueError("independent terminal roster mismatch")
        return _deny("historical publication handoffs audited hold",publication_handoff_ledger_valid=True,
                     independent_handoff_anchor_valid=True,
                     temporal_quarantine_active=origin[0]["temporal_quarantine_active"],
                     recovery_publication_frozen=origin[0]["conflict_revision"] is not None,
                     handoff_head_sha256=head,handoff_event_count=count,
                     consumed_handoff_nonce_count=len(used)-len(origin[3]),
                     terminal_roster_sha256=_pin(old),terminal_revision=old["revision"],
                     revoked_witness_ids=old["revoked"])
    except base.retrieval.ERRORS:
        return _deny("publication witness handoff audit denied")
    finally:
        if conn is not None:
            conn.close()
