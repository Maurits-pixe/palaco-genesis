"""v19.1 durable constitutional checkpoint chain and separate finality witnesses.

Finality means signed local evidence custody only. Independent pins and
complete current source histories remain mandatory. Never grants authority.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_checkpoint_v190 as master

archive = master.archive
bundle = master.bundle
anchors = master.anchors
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-FINALITY-V1"
MAX_RECORDS = 4096
FIELDS = {"version","context_digest","sequence","previous_finality","checkpoint_digest",
          "previous_checkpoint","witness_ids","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE constitutional_finality (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 checkpoint_digest TEXT NOT NULL UNIQUE,
 checkpoint BLOB NOT NULL,
 finality BLOB NOT NULL
);"""


def _anchor(head,count):
    check_hex(head)
    if (type(count) is not int or not 0 <= count <= MAX_RECORDS
            or (head == ZERO) != (count == 0)):
        raise EvidenceRejected("invalid independent finality anchor")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("master ledger destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","constitutional_finality",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected master ledger schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected master ledger journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > archive.MAX_DB):
        raise EvidenceRejected("master ledger oversized")


def _policy(path,state,council,witnesses):
    paths,_,_,_,_,_,_,_,c,_,_,context = master._policy(state,council)
    for source in paths:
        master.publication._separate(path,source)
    f = bundle._roster(witnesses)
    if set(c) & set(f):
        raise EvidenceRejected("finality witnesses overlap constitutional council")
    # Reuse the complete v19.0 policy gate for separation from every
    # other constitutional role, not just the council.
    master._policy(state,f)
    final_context = digest(serialize({"version":VERSION,"master_context":context,
                                     "witnesses":sorted(f)}))
    return c,f,context,final_context


def _snapshot(path,state,council,witnesses):
    c,f,context,final_context = _policy(path,state,council,witnesses)
    pins,histories,_,verified_context = master._snapshot(state,c)
    other,other_histories,_,_ = master._snapshot(state,f)
    if verified_context != context or pins != other or histories != other_histories:
        raise EvidenceRejected("finality source rechecks disagree")
    return pins,histories,c,f,context,final_context


def _body(context,seq,previous,checkpoint_pin,previous_checkpoint,witnesses):
    _anchor(previous,seq-1)
    _anchor(previous_checkpoint,seq-1)
    check_hex(checkpoint_pin)
    if not 1 <= seq <= MAX_RECORDS:
        raise EvidenceRejected("master ledger capacity exceeded")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_finality":previous,"checkpoint_digest":checkpoint_pin,
            "previous_checkpoint":previous_checkpoint,"witness_ids":sorted(witnesses),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _checkpoint(raw,pin,c,context,seq,previous,histories,prior):
    doc = master._read(raw,pin,c,context)
    pins = {k:doc[k] for k in master.PIN_FIELDS}
    master._prefix(histories,pins)
    if doc["sequence"] != seq or doc["previous_digest"] != previous:
        raise EvidenceRejected("master checkpoint sequence or predecessor mismatch")
    if prior is not None:
        if (any(pins[n] < prior[n] for _,n in master.PAIRS)
                or all(pins[k] == prior[k] for k in master.PIN_FIELDS)):
            raise EvidenceRejected("master checkpoint did not advance")
    return doc


def _replay(con,c,f,context,final_context,histories,head,count):
    _anchor(head,count)
    _schema(con)
    previous,checkpoint_previous,prior,seen = ZERO,ZERO,None,0
    for seq,(number,pin,cp,raw,finality) in enumerate(con.execute(
            "SELECT sequence,record_digest,checkpoint_digest,checkpoint,finality "
            "FROM constitutional_finality ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq > count or seq != number:
            raise EvidenceRejected("master ledger sequence mismatch")
        doc = _checkpoint(raw,cp,c,context,seq,checkpoint_previous,histories,prior)
        final = anchors._read(finality,pin,FIELDS,f)
        anchors._equal(final,_body(final_context,seq,previous,cp,checkpoint_previous,f))
        previous,checkpoint_previous,prior,seen = pin,cp,doc,seq
    if seen != count or previous != head:
        raise EvidenceRejected("master ledger rollback or split history")
    return checkpoint_previous,prior


def append(path,state,council,witnesses,keys,prior_head,prior_count,checkpoint,checkpoint_pin):
    _anchor(prior_head,prior_count)
    try:
        with closing(archive._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            pins,histories,c,f,context,final_context = _snapshot(path,state,council,witnesses)
            bundle._signers(keys,f)
            old_pin,prior = _replay(con,c,f,context,final_context,histories,prior_head,prior_count)
            seq = prior_count+1
            doc = _checkpoint(checkpoint,checkpoint_pin,c,context,seq,old_pin,histories,prior)
            if any(doc[k] != pins[k] for k in master.PIN_FIELDS):
                raise EvidenceRejected("new checkpoint must bind exact current source anchors")
            raw = bundle._signed(_body(final_context,seq,prior_head,checkpoint_pin,old_pin,f),keys)
            pin = digest(raw)
            con.execute("INSERT INTO constitutional_finality VALUES (?,?,?,?,?)",
                        (seq,pin,checkpoint_pin,checkpoint,raw))
            _replay(con,c,f,context,final_context,histories,pin,seq)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic master registration denied") from exc
    return {"status":"LOCAL_FINALITY_RECORD_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":seq,"checkpoint_digest":checkpoint_pin,"record":raw,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect(path,state,council,witnesses,head,count):
    _anchor(head,count)
    try:
        with closing(archive._connect(path,True)) as con:
            con.execute("BEGIN")
            pins,histories,c,f,context,final_context = _snapshot(path,state,council,witnesses)
            cp,prior = _replay(con,c,f,context,final_context,histories,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("master ledger inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_CONSTITUTIONAL_LEDGER","head":head,"count":count,
            "checkpoint_digest":cp,
            "current_coverage":prior is not None and all(prior[k]==pins[k] for k in master.PIN_FIELDS),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
