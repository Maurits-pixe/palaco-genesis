"""v19.2 independent constitutional finality publication reference.

Separate SQLite journal with independently retained head/count. External-only
records are authenticated testimony, not proof of missing source histories.
No release, network service or consensus finality.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_ledger_v191 as ledger

master = ledger.master
archive = ledger.archive
bundle = ledger.bundle
anchors = ledger.anchors
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-FINALITY-PUBLICATION-V1"
FIELDS = {"version","context_digest","sequence","previous_receipt","finality_digest",
          "checkpoint_digest","publisher_ids","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE finality_publications (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 finality_digest TEXT NOT NULL UNIQUE,
 checkpoint BLOB NOT NULL,
 finality BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("finality publication destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","finality_publications",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected finality publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected publication journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > archive.MAX_DB):
        raise EvidenceRejected("finality publication capacity exceeded")


def _body(context,seq,previous,fp,cp,p):
    ledger._anchor(previous,seq-1)
    check_hex(fp)
    check_hex(cp)
    if not 1 <= seq <= ledger.MAX_RECORDS:
        raise EvidenceRejected("finality publication capacity exceeded")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_receipt":previous,"finality_digest":fp,"checkpoint_digest":cp,
            "publisher_ids":sorted(p),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,c,f,p,context,fc,pc,head,count):
    ledger._anchor(head,count)
    _schema(con)
    previous,fp,cp,prior,seen = ZERO,ZERO,ZERO,None,0
    history = []
    for seq,(number,pin,next_fp,checkpoint,finality,receipt) in enumerate(con.execute(
            "SELECT sequence,receipt_digest,finality_digest,checkpoint,finality,receipt "
            "FROM finality_publications ORDER BY sequence LIMIT ?",(ledger.MAX_RECORDS+1,)),1):
        if seq > count or seq != number:
            raise EvidenceRejected("finality publication sequence mismatch")
        next_cp = digest(checkpoint)
        doc = master._read(checkpoint,next_cp,c,context)
        if doc["sequence"] != seq or doc["previous_digest"] != cp:
            raise EvidenceRejected("published checkpoint predecessor mismatch")
        if prior is not None:
            if (any(doc[n] < prior[n] for _,n in master.PAIRS)
                    or all(doc[k] == prior[k] for k in master.PIN_FIELDS)
                    or any(doc[n] == prior[n] and doc[h] != prior[h] for h,n in master.PAIRS)):
                raise EvidenceRejected("published source anchors do not advance consistently")
        final = anchors._read(finality,next_fp,ledger.FIELDS,f)
        anchors._equal(final,ledger._body(fc,seq,fp,next_cp,cp,f))
        signed = anchors._read(receipt,pin,FIELDS,p)
        anchors._equal(signed,_body(pc,seq,previous,next_fp,next_cp,p))
        history.append(next_fp)
        previous,fp,cp,prior,seen = pin,next_fp,next_cp,doc,seq
    if seen != count or previous != head:
        raise EvidenceRejected("finality publication rollback or split history")
    return tuple(history)


@contextmanager
def _sources(path,local,state,council,witnesses,publishers,publication_id,head,count,write):
    master.publication._separate(path,local)
    c,f,context,fc = ledger._policy(local,state,council,witnesses)
    paths = master._policy(state,council)[0]
    for source in paths:
        master.publication._separate(path,source)
    p = bundle._roster(publishers)
    if set(p) & (set(c)|set(f)):
        raise EvidenceRejected("publication quorum overlaps council or finality witnesses")
    master._policy(state,p)
    check_hex(publication_id)
    pc = digest(serialize({"version":VERSION,"finality_context":fc,
                           "publication_id":publication_id,"publishers":sorted(p)}))
    try:
        # Fixed lock order: publication, master ledger, source snapshots.
        with closing(archive._connect(path,not write)) as ext:
            ext.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with closing(archive._connect(local,True)) as src:
                src.execute("BEGIN")
                ledger._schema(src)
                pins,histories,_,_,_,_ = ledger._snapshot(local,state,c,f)
                pp,ph,_,_ = master._snapshot(state,p)
                if pins != pp or histories != ph:
                    raise EvidenceRejected("independent publication source recheck disagrees")
                _,latest = ledger._replay(src,c,f,context,fc,histories,head,count)
                actual = tuple(pin for (pin,) in src.execute(
                    "SELECT record_digest FROM constitutional_finality ORDER BY sequence"))
                coverage = latest is not None and all(latest[k]==pins[k] for k in master.PIN_FIELDS)
                yield ext,src,c,f,p,context,fc,pc,actual,coverage
                ext.execute("COMMIT")
                src.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("finality publication transaction unavailable") from exc


def _classify(actual,published,coverage):
    shared = min(len(actual),len(published))
    if actual[:shared] != published[:shared]:
        return "QUARANTINE_CONFLICTING_FINALITY_PUBLICATIONS"
    if len(published)>len(actual):
        return "QUARANTINE_FINALITY_PUBLICATION_AHEAD"
    if not coverage:
        return "QUARANTINE_MASTER_COVERAGE_INCOMPLETE"
    if len(published)<len(actual):
        return "LOCAL_FINALITY_AWAITS_PUBLICATION"
    return "VERIFIED_MATCHING_FINALITY_PUBLICATION"


def reconcile(path,local,state,council,witnesses,publishers,publication_id,head,count,
              receipt_head,receipt_count):
    with _sources(path,local,state,council,witnesses,publishers,publication_id,head,count,False) as data:
        ext,_,c,f,p,context,fc,pc,actual,coverage = data
        published = _replay(ext,c,f,p,context,fc,pc,receipt_head,receipt_count)
        status = _classify(actual,published,coverage)
    return {"status":status,"local_count":count,"published_count":receipt_count,
            "current_coverage":coverage,"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def publish(path,local,state,council,witnesses,publishers,publication_id,head,count,
            receipt_head,receipt_count,keys):
    with _sources(path,local,state,council,witnesses,publishers,publication_id,head,count,True) as data:
        ext,src,c,f,p,context,fc,pc,actual,coverage = data
        bundle._signers(keys,p)
        published = _replay(ext,c,f,p,context,fc,pc,receipt_head,receipt_count)
        if _classify(actual,published,coverage) != "LOCAL_FINALITY_AWAITS_PUBLICATION":
            raise EvidenceRejected("compatible finality history and current coverage required")
        seq = receipt_count+1
        fp,cp,checkpoint,finality = src.execute(
            "SELECT record_digest,checkpoint_digest,checkpoint,finality FROM constitutional_finality "
            "WHERE sequence=?",(seq,)).fetchone()
        receipt = bundle._signed(_body(pc,seq,receipt_head,fp,cp,p),keys)
        pin = digest(receipt)
        ext.execute("INSERT INTO finality_publications VALUES (?,?,?,?,?,?)",
                    (seq,pin,fp,checkpoint,finality,receipt))
        if _replay(ext,c,f,p,context,fc,pc,pin,seq) != actual[:seq]:
            raise EvidenceRejected("finality publication prefix mismatch")
    return {"status":"LOCAL_FINALITY_PUBLICATION_REQUIRES_INDEPENDENT_PIN","receipt":receipt,
            "receipt_head":pin,"receipt_count":seq,"finality_digest":fp,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_receipt(path,local,state,council,witnesses,publishers,publication_id,head,count,
                    prior_head,prior_count,expected_finality_digest):
    ledger._anchor(prior_head,prior_count)
    check_hex(expected_finality_digest)
    with _sources(path,local,state,council,witnesses,publishers,publication_id,head,count,False) as data:
        ext,_,c,f,p,context,fc,pc,actual,coverage = data
        seq = prior_count+1
        row = ext.execute("SELECT receipt_digest,finality_digest,receipt FROM finality_publications "
                          "WHERE sequence=?",(seq,)).fetchone()
        if row is None or row[1] != expected_finality_digest:
            raise EvidenceRejected("expected committed finality receipt unavailable")
        pin,fp,receipt = row
        published = _replay(ext,c,f,p,context,fc,pc,pin,seq)
        signed = anchors._read(receipt,pin,FIELDS,p)
        if (signed["previous_receipt"] != prior_head or len(actual)<seq
                or published != actual[:seq] or not coverage):
            raise EvidenceRejected("recovered finality receipt lacks compatible evidence")
    return {"status":"RECOVERED_FINALITY_RECEIPT_REQUIRES_INDEPENDENT_PIN","receipt":receipt,
            "receipt_head":pin,"receipt_count":seq,"finality_digest":fp,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
