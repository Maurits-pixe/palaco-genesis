"""v20.3 dual historical rosters and offline emergency stop.

Publisher transitions permanently bind previously observed stop receipts.
Witness lineage retains its original v20.2 genesis policy. Offline stop
only freezes an exact local state; it cannot establish external freshness.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize,strictly_parse
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_stop_succession_v202 as witnesses

publication = witnesses.publication
safety = witnesses.safety
runtime = witnesses.runtime
admission = witnesses.admission
segments = witnesses.segments
bundle = witnesses.bundle
anchors = witnesses.anchors
VERSION = "PALACO-BT-CI-STOP-PUBLISHER-SUCCESSION-V1"
FIELDS = {"version","context_digest","sequence","previous_digest","previous_ids",
          "new_keys","phase","stop_receipt","witness_head","witness_count",
          "quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE publisher_successions (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 transition_digest TEXT NOT NULL UNIQUE,
 outgoing BLOB NOT NULL,
 incoming BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("publisher succession destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("publisher succession initialization denied") from exc


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","publisher_successions",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected publisher succession schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected publisher succession journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>4*1024*1024):
        raise EvidenceRejected("publisher succession store oversized")


def _policy(path,witness_path,policy,publisher_id):
    _,wc = witnesses._policy(witness_path,policy)
    for other in (witness_path,policy["external"],policy["path"],
                  policy["source"]["path"],policy["source"]["local"]):
        admission.transport.dossier.master.publication._separate(path,other)
    check_hex(publisher_id)
    if publisher_id==ZERO:
        raise EvidenceRejected("nonzero publisher lineage identity required")
    _,p,_ = witnesses._validate_roster(policy,policy["genesis"])
    context = digest(serialize({"version":VERSION,"witness_context":wc,
                                "publisher_id":publisher_id,"genesis":sorted(p)}))
    return p,context


def _ids(history):
    return {k for roster in history for k in roster}


def _validate(policy,roster,whistory):
    p,_ = admission._policy(policy["source"]["registry_id"],roster,policy["source"]["trust"])
    for w in whistory:
        a = witnesses._publication(policy,w)
        a.pop("migration_pin")
        a["publishers"] = p
        publication._policy(**a)
    return p


def _body(context,seq,previous,old,new,phase,receipt_pin,whead,wcount):
    witnesses._anchor(previous,seq-1)
    witnesses._anchor(whead,wcount)
    check_hex(receipt_pin)
    if not 1<=seq<=witnesses.MAX_TRANSITIONS or phase not in ("OUTGOING","INCOMING"):
        raise EvidenceRejected("invalid publisher succession transition")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"previous_ids":sorted(old),
            "new_keys":witnesses._keys(new),"phase":phase,"stop_receipt":receipt_pin,
            "witness_head":whead,"witness_count":wcount,"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _replay(con,policy,genesis,context,head,count,whistory,wtips):
    witnesses._anchor(head,count)
    _schema(con)
    history = [_validate(policy,genesis,whistory)]
    used = set(genesis)
    previous,seen,stop_pin,last_wcount = ZERO,0,ZERO,0
    stop_generation = None
    for seq,(number,pin,outgoing,incoming) in enumerate(con.execute(
            "SELECT sequence,transition_digest,outgoing,incoming FROM publisher_successions "
            "ORDER BY sequence LIMIT ?",(witnesses.MAX_TRANSITIONS+1,)),1):
        if seq>count or seq!=number or any(type(x) is not bytes or not 0<len(x)<=8192
                                           for x in (outgoing,incoming)):
            raise EvidenceRejected("invalid publisher succession row")
        old = history[-1]
        doc = anchors._read(outgoing,digest(outgoing),FIELDS,old)
        new = _validate(policy,witnesses._decode_keys(doc["new_keys"]),whistory)
        if used&set(new):
            raise EvidenceRejected("retired publisher key cannot be reused")
        rp,wh,wc = doc["stop_receipt"],doc["witness_head"],doc["witness_count"]
        witnesses._anchor(wh,wc)
        if wc<last_wcount or wc>=len(wtips) or wtips[wc]!=wh:
            raise EvidenceRejected("publisher transition witness prefix mismatch")
        if stop_pin!=ZERO and rp!=stop_pin:
            raise EvidenceRejected("published stop cannot disappear on rotation")
        if stop_pin==ZERO and rp!=ZERO:
            stop_generation = seq-1
        check_hex(rp)
        anchors._equal(doc,_body(context,seq,previous,old,new,"OUTGOING",rp,wh,wc))
        signed = anchors._read(incoming,digest(incoming),FIELDS,new)
        anchors._equal(signed,_body(context,seq,previous,old,new,"INCOMING",rp,wh,wc))
        if witnesses._pin(outgoing,incoming)!=pin:
            raise EvidenceRejected("publisher transition digest mismatch")
        history.append(new)
        used.update(new)
        previous,seen,stop_pin,last_wcount = pin,seq,rp,wc
    if seen!=count or previous!=head:
        raise EvidenceRejected("publisher succession rollback or fork")
    return history,stop_pin,stop_generation


@contextmanager
def _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
            write=False,witness_write=False):
    genesis,context = _policy(path,witness_path,policy,publisher_id)
    # All operations lock witness lineage before publisher lineage.
    with witnesses._locked(witness_path,policy,witness_head,witness_count,witness_write) as wd:
        wcon,wgen,wcontext,whistory = wd
        wtips = (ZERO,)+tuple(pin for (pin,) in wcon.execute(
            "SELECT transition_digest FROM witness_successions ORDER BY sequence"))
        try:
            with closing(segments._connect(path,not write)) as con:
                con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                phistory,stop_pin,stop_generation = _replay(
                    con,policy,genesis,context,head,count,whistory,wtips)
                yield con,genesis,context,wd,wtips,phistory,stop_pin,stop_generation
                if con.in_transaction:
                    con.execute("COMMIT")
        except sqlite3.Error as exc:
            raise EvidenceRejected("publisher succession transaction denied") from exc


def _args(policy,w,p):
    return dict(witnesses._publication(policy,w),publishers=p)


@contextmanager
def _stop_state(policy,data,receipt_pin):
    _,_,_,wd,_,phistory,permanent,generation = data
    whistory = wd[3]
    if permanent!=ZERO and permanent!=receipt_pin:
        raise EvidenceRejected("historically bound stop receipt cannot disappear")
    a = _args(policy,whistory[-1],phistory[-1])
    a.pop("migration_pin")
    with publication._locked(**a,write=False) as ext:
        con,_,_,_ = ext
        publication._schema(con)
        rows = con.execute("SELECT stop,receipt FROM stop_publication LIMIT 2").fetchall()
        wg,pg = len(whistory)-1,len(phistory)-1
        if rows:
            if len(rows)!=1:
                raise EvidenceRejected("multiple published stops")
            wg,w = witnesses._historical(rows[0][0],whistory)
            raw = rows[0][1]
            if type(raw) is not bytes or not 0<len(raw)<=8192:
                raise EvidenceRejected("invalid historical stop receipt")
            doc = strictly_parse(raw,publication.FIELDS)
            matches = [i for i,p in enumerate(phistory) if doc["publisher_ids"]==sorted(p)]
            if len(matches)!=1:
                raise EvidenceRejected("stop publisher quorum absent from lineage")
            pg = matches[0]
            if permanent!=ZERO:
                if pg!=generation:
                    raise EvidenceRejected("stop publisher generation changed")
            elif pg!=len(phistory)-1:
                raise EvidenceRejected("unanchored retired publisher receipt")
        a = _args(policy,whistory[wg],phistory[pg])
        a.pop("migration_pin")
        sp,p,pc = publication._policy(**a)
        stop = publication._replay(con,sp,p,pc,policy["migration_pin"],receipt_pin)
        yield stop,wg,pg,sp


def _local(policy,sp,runtime_head,stop):
    source = policy["source"]
    return (source["head"],source["count"],policy["migration_pin"],runtime_head,
            stop["stop_pin"] if stop else ZERO)


def inspect(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,receipt_pin):
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count) as data:
        with _stop_state(policy,data,receipt_pin) as (stop,wg,pg,_):
            return {"status":"VERIFIED_DUAL_HISTORICAL_SUCCESSION",
                    "head":head,"count":count,"witness_head":witness_head,"witness_count":witness_count,
                    "current_publishers":sorted(data[5][-1]),"current_witnesses":sorted(data[3][3][-1]),
                    "retired_publishers":sorted(_ids(data[5][:-1])),
                    "stopped":stop is not None,"stop_witness_generation":wg if stop else None,
                    "stop_publisher_generation":pg if stop else None,
                    "stop_pin":stop["stop_pin"] if stop else ZERO,
                    "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def rotate_publishers(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
                      receipt_pin,runtime_head,old_keys,new_keys,new_publishers):
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,True) as data:
        con,genesis,context,wd,wtips,history,_,_ = data
        old = history[-1]
        new = _validate(policy,new_publishers,wd[3])
        if _ids(history)&set(new):
            raise EvidenceRejected("retired publisher key cannot be reused")
        bundle._signers(old_keys,old)
        bundle._signers(new_keys,new)
        with _stop_state(policy,data,receipt_pin) as (stop,_,_,sp):
            with closing(segments._connect(policy["source"]["local"],True)) as local:
                local.execute("BEGIN")
                safety._read(local,sp,*_local(policy,sp,runtime_head,stop))
                seq = count+1
                outgoing = bundle._signed(_body(context,seq,head,old,new,"OUTGOING",
                                                receipt_pin,witness_head,witness_count),old_keys)
                incoming = bundle._signed(_body(context,seq,head,old,new,"INCOMING",
                                                receipt_pin,witness_head,witness_count),new_keys)
                pin = witnesses._pin(outgoing,incoming)
                con.execute("INSERT INTO publisher_successions VALUES (?,?,?,?)",(seq,pin,outgoing,incoming))
                _replay(con,policy,genesis,context,pin,seq,wd[3],wtips)
                con.execute("COMMIT")
                local.execute("COMMIT")
    return {"head":pin,"count":seq,"outgoing":outgoing,"incoming":incoming,
            "current_publishers":sorted(new),"stopped":stop is not None,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def rotate_witnesses(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
                     receipt_pin,runtime_head,old_keys,new_keys,new_witnesses):
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
                 witness_write=True) as data:
        _,_,_,wd,_,phistory,_,_ = data
        con,genesis,context,history = wd
        old = history[-1]
        new = witnesses._validate_roster(policy,new_witnesses)[0][1]
        if (_ids(history)|_ids(phistory))&set(new):
            raise EvidenceRejected("historical witness or publisher key cannot be reused")
        bundle._signers(old_keys,old)
        bundle._signers(new_keys,new)
        with _stop_state(policy,data,receipt_pin) as (stop,_,_,sp):
            with closing(segments._connect(policy["source"]["local"],True)) as local:
                local.execute("BEGIN")
                safety._read(local,sp,*_local(policy,sp,runtime_head,stop))
                seq = witness_count+1
                outgoing = bundle._signed(witnesses._body(context,seq,witness_head,old,new,"OUTGOING"),old_keys)
                incoming = bundle._signed(witnesses._body(context,seq,witness_head,old,new,"INCOMING"),new_keys)
                pin = witnesses._pin(outgoing,incoming)
                con.execute("INSERT INTO witness_successions VALUES (?,?,?,?)",(seq,pin,outgoing,incoming))
                witnesses._replay(con,policy,genesis,context,pin,seq)
                con.execute("COMMIT")
                local.execute("COMMIT")
    return {"head":pin,"count":seq,"stopped":stop is not None,
            "current_witnesses":sorted(new),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def offline_stop(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
                 receipt_pin,runtime_head,keys,reason_digest):
    """No publication/incident DB access; exact local and roster pins required."""
    if receipt_pin!=ZERO:
        raise EvidenceRejected("known published stop remains permanent")
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count) as data:
        if data[6]!=ZERO:
            raise EvidenceRejected("historically bound stop remains permanent")
        a = _args(policy,data[3][3][-1],data[5][-1])
        for k in ("external","publishers","publication_id"):
            a.pop(k)
        return safety.emergency_stop(**a,runtime_head=runtime_head,keys=keys,reason_digest=reason_digest)


def publish_stop(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
                 runtime_head,stop_pin,keys):
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count) as data:
        if data[6]!=ZERO:
            raise EvidenceRejected("historically bound stop cannot be replaced")
        return publication.publish(**_args(policy,data[3][3][-1],data[5][-1]),
                                   runtime_head=runtime_head,stop_pin=stop_pin,keys=keys)


def dispatch(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count,
             receipt_pin,runtime_head,conflict_head,conflict_count,operation,parameters):
    with _locked(path,witness_path,policy,publisher_id,head,count,witness_head,witness_count) as data:
        with _stop_state(policy,data,receipt_pin) as (stop,_,_,_):
            if stop is not None:
                raise EvidenceRejected("historical published emergency stop blocks runtime")
            return publication.dispatch(**_args(policy,data[3][3][-1],data[5][-1]),
                receipt_pin=receipt_pin,runtime_head=runtime_head,conflict_head=conflict_head,
                conflict_count=conflict_count,operation=operation,parameters=parameters)
