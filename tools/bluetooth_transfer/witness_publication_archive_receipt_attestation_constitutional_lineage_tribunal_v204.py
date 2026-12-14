"""v20.4 independent dual-lineage checkpoints and permanent quarantine.

Tribunal signatures attest replayed source tips, not independent proof of
external custody. A compromise report is an allegation, not proof.
No recovery authority, fork selection or automatic release.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
import json
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_publisher_succession_v203 as dual

witnesses = dual.witnesses
admission = dual.admission
segments = dual.segments
bundle = dual.bundle
anchors = dual.anchors
VERSION = "PALACO-BT-CI-DUAL-LINEAGE-TRIBUNAL-V1"
MAX_CHECKPOINTS = 256
MAX_TIPS = 16384
FIELDS = {"version","context_digest","sequence","previous_digest","witness_head","witness_count",
          "publisher_head","publisher_count","witness_history_digest","publisher_history_digest",
          "stop_receipt","reason_digest","classification","tribunal_ids","quarantine",
          "decision","authorization","signatures"}
SCHEMA = """CREATE TABLE tribunal_checkpoints (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 witness_tips BLOB NOT NULL,
 publisher_tips BLOB NOT NULL
);"""
SOURCE_FIELDS = {"path","witness_path","policy","publisher_id","head","count",
                 "witness_head","witness_count"}


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("tribunal destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("tribunal initialization denied") from exc


def _policy(path,source,tribunal,tribunal_id):
    if type(source) is not dict or set(source)!=SOURCE_FIELDS:
        raise EvidenceRejected("exact independently trusted dual lineage source required")
    policy = source["policy"]
    _,dc = dual._policy(source["path"],source["witness_path"],policy,source["publisher_id"])
    for other in (source["path"],source["witness_path"],policy["external"],policy["path"],
                  policy["source"]["path"],policy["source"]["local"]):
        admission.transport.dossier.master.publication._separate(path,other)
    t,_ = admission._policy(policy["source"]["registry_id"],tribunal,policy["source"]["trust"])
    stop_policy,p,_ = witnesses._validate_roster(policy,policy["genesis"])
    roles,e,_ = stop_policy
    if set(t)&(set(e)|set(p)|set(roles[0])|set(roles[1])|set(roles[2])):
        raise EvidenceRejected("tribunal overlaps constitutional signing roles")
    check_hex(tribunal_id)
    if tribunal_id==ZERO:
        raise EvidenceRejected("nonzero tribunal identity required")
    context = digest(serialize({"version":VERSION,"dual_context":dc,
                               "tribunal_id":tribunal_id,"tribunal":sorted(t)}))
    return t,context


def _anchor(head,count):
    admission._anchor(head,count)
    if count>MAX_CHECKPOINTS:
        raise EvidenceRejected("tribunal checkpoint capacity exceeded")


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","tribunal_checkpoints",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected tribunal schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected tribunal journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>16*1024*1024):
        raise EvidenceRejected("tribunal store oversized")


def _tips(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_TIPS:
        raise EvidenceRejected("invalid checkpoint history size")
    try:
        value = json.loads(raw)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise EvidenceRejected("invalid checkpoint history") from exc
    if (type(value) is not list or not 1<=len(value)<=witnesses.MAX_TRANSITIONS+1
            or value[0]!=ZERO or serialize(value)!=raw):
        raise EvidenceRejected("invalid canonical checkpoint history")
    for pin in value:
        check_hex(pin)
    if len(set(value))!=len(value):
        raise EvidenceRejected("repeated historical anchor")
    return tuple(value)


def _classify(previous,w,p,receipt_pin,reason):
    check_hex(receipt_pin)
    check_hex(reason)
    if previous is not None:
        oldw,oldp,oldreceipt,oldstatus = previous
        if oldstatus.startswith("QUARANTINE_"):
            raise EvidenceRejected("tribunal quarantine is permanent")
        if w[:len(oldw)]!=oldw or p[:len(oldp)]!=oldp:
            return "QUARANTINE_LINEAGE_ROLLBACK_OR_FORK"
        if oldreceipt!=ZERO and receipt_pin!=oldreceipt:
            return "QUARANTINE_STOP_RECEIPT_CONFLICT"
    if reason!=ZERO:
        return "QUARANTINE_REPORTED_COMPROMISE"
    if previous is None:
        return "BASELINE_CHECKPOINT"
    if (w,p,receipt_pin)==previous[:3]:
        raise EvidenceRejected("unchanged tribunal checkpoint")
    return "MONOTONIC_CHECKPOINT"


def _body(t,context,seq,previous_pin,previous,w,p,receipt_pin,reason):
    _anchor(previous_pin,seq-1)
    if not 1<=seq<=MAX_CHECKPOINTS:
        raise EvidenceRejected("tribunal sequence capacity exceeded")
    status = _classify(previous,w,p,receipt_pin,reason)
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous_pin,"witness_head":w[-1],"witness_count":len(w)-1,
            "publisher_head":p[-1],"publisher_count":len(p)-1,
            "witness_history_digest":digest(serialize(w)),
            "publisher_history_digest":digest(serialize(p)),
            "stop_receipt":receipt_pin,"reason_digest":reason,"classification":status,
            "tribunal_ids":sorted(t),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,t,context,head,count):
    _anchor(head,count)
    _schema(con)
    previous_pin,seen,previous = ZERO,0,None
    for seq,(number,pin,raw,wr,pr) in enumerate(con.execute(
            "SELECT sequence,record_digest,payload,witness_tips,publisher_tips FROM tribunal_checkpoints "
            "ORDER BY sequence LIMIT ?",(MAX_CHECKPOINTS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("tribunal sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,t)
        w,p = _tips(wr),_tips(pr)
        body = _body(t,context,seq,previous_pin,previous,w,p,doc["stop_receipt"],doc["reason_digest"])
        anchors._equal(doc,body)
        previous = (w,p,doc["stop_receipt"],doc["classification"])
        previous_pin,seen = pin,seq
    if seen!=count or previous_pin!=head:
        raise EvidenceRejected("tribunal checkpoint rollback or fork")
    return previous


@contextmanager
def _locked(path,source,tribunal,tribunal_id,head,count,write=False):
    t,context = _policy(path,source,tribunal,tribunal_id)
    try:
        with closing(segments._connect(path,not write)) as con:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            previous = _replay(con,t,context,head,count)
            yield con,t,context,previous
            if con.in_transaction:
                con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("tribunal transaction denied") from exc


def _current(data,t):
    whistory = data[3][3]
    phistory = data[5]
    if set(t)&(dual._ids(whistory)|dual._ids(phistory)):
        raise EvidenceRejected("tribunal overlaps historical witness or publisher")
    w = data[4]
    p = (ZERO,)+tuple(pin for (pin,) in data[0].execute(
        "SELECT transition_digest FROM publisher_successions ORDER BY sequence"))
    return w,p


def append(path,source,tribunal,tribunal_id,head,count,receipt_pin,keys,reason_digest=ZERO):
    """Observe exact pinned source histories, then durably attest their comparison."""
    with _locked(path,source,tribunal,tribunal_id,head,count,True) as journal:
        con,t,context,previous = journal
        bundle._signers(keys,t)
        with dual._locked(**source) as data:
            w,p = _current(data,t)
            with dual._stop_state(source["policy"],data,receipt_pin):
                body = _body(t,context,count+1,head,previous,w,p,receipt_pin,reason_digest)
                raw = bundle._signed(body,keys)
                pin = digest(raw)
                con.execute("INSERT INTO tribunal_checkpoints VALUES (?,?,?,?,?)",
                            (count+1,pin,raw,serialize(w),serialize(p)))
                _replay(con,t,context,pin,count+1)
                # Retain exact read snapshots through the local journal commit.
                con.execute("COMMIT")
    return {"head":pin,"count":count+1,"record":raw,"classification":body["classification"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect(path,source,tribunal,tribunal_id,head,count):
    """Historical tribunal testimony only; does not open live source stores."""
    with _locked(path,source,tribunal,tribunal_id,head,count) as journal:
        last = journal[3]
    return {"status":"VERIFIED_TRIBUNAL_TESTIMONY","head":head,"count":count,
            "classification":last[3] if last else "EMPTY",
            "witness_head":last[0][-1] if last else ZERO,
            "publisher_head":last[1][-1] if last else ZERO,
            "stop_receipt":last[2] if last else ZERO,
            "permanently_quarantined":bool(last and last[3].startswith("QUARANTINE_")),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def dispatch(path,source,tribunal,tribunal_id,head,count,receipt_pin,runtime_head,
             conflict_head,conflict_count,operation,parameters):
    """Require the exact current dual-lineage checkpoint before guarded writes."""
    with _locked(path,source,tribunal,tribunal_id,head,count) as journal:
        _,t,_,last = journal
        if last is None or last[3].startswith("QUARANTINE_"):
            raise EvidenceRejected("tribunal checkpoint required or permanent quarantine")
        with dual._locked(**source) as data:
            w,p = _current(data,t)
            if (w,p,receipt_pin)!=last[:3]:
                raise EvidenceRejected("current lineages require a matching tribunal checkpoint")
            with dual._stop_state(source["policy"],data,receipt_pin) as (stop,_,_,_):
                if stop is not None:
                    raise EvidenceRejected("published emergency stop remains permanent")
                return dual.dispatch(**source,receipt_pin=receipt_pin,runtime_head=runtime_head,
                    conflict_head=conflict_head,conflict_count=conflict_count,
                    operation=operation,parameters=parameters)
