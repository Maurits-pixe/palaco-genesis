"""v19.7 independently pinned recipient registry publication reference.

Every published event retains its original governor signatures and a
separate two-publisher receipt. No network service or global replay gate.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_admission_v196 as admission

bundle = admission.bundle
anchors = admission.anchors
segments = admission.segments
VERSION = "PALACO-BT-CI-ADMISSION-PUBLICATION-V1"
FIELDS = {"version","context_digest","sequence","previous_receipt","event_digest",
          "publisher_ids","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE admission_publications (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 event BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""


def _policy(registry_id,governors,trust,publishers,publication_id):
    g,context = admission._policy(registry_id,governors,trust)
    p,_ = admission._policy(registry_id,publishers,trust)
    if set(g)&set(p):
        raise EvidenceRejected("admission publication overlaps governors")
    check_hex(publication_id)
    pc = digest(serialize({"version":VERSION,"admission_context":context,
                           "publication_id":publication_id,"publishers":sorted(p)}))
    return g,p,context,pc


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("admission publication destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("admission publication initialization failed") from exc


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","admission_publications",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected admission publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected admission publication journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("admission publication capacity exceeded")


def _body(pc,seq,previous,event_pin,p):
    admission._anchor(previous,seq-1)
    check_hex(event_pin)
    if not 1<=seq<=admission.MAX_EVENTS:
        raise EvidenceRejected("admission publication capacity exceeded")
    return {"version":VERSION,"context_digest":pc,"sequence":seq,
            "previous_receipt":previous,"event_digest":event_pin,
            "publisher_ids":sorted(p),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _replay(con,g,p,context,pc,head,count):
    admission._anchor(head,count)
    _schema(con)
    state = {"active":set(),"revoked":set(),"sessions":{},"transfers":set(),
             "bundles":set(),"segments":{},"indices":{},"receipts":{}}
    previous,event_previous,seen = ZERO,ZERO,0
    history = []
    for seq,(number,pin,event_pin,event,receipt) in enumerate(con.execute(
            "SELECT sequence,receipt_digest,event_digest,event,receipt "
            "FROM admission_publications ORDER BY sequence LIMIT ?",
            (admission.MAX_EVENTS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("admission publication sequence mismatch")
        doc = anchors._read(event,event_pin,admission.FIELDS,g)
        anchors._equal(doc,admission._body(context,seq,event_previous,
                                           doc["action"],doc["evidence"],g))
        admission._apply(state,doc["action"],doc["evidence"])
        signed = anchors._read(receipt,pin,FIELDS,p)
        anchors._equal(signed,_body(pc,seq,previous,event_pin,p))
        history.append(event_pin)
        previous,event_previous,seen = pin,event_pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("admission publication rollback or split history")
    return tuple(history),state


@contextmanager
def _sources(path,local,registry_id,governors,trust,publishers,publication_id,head,count,write):
    admission.transport.dossier.master.publication._separate(path,local)
    g,p,context,pc = _policy(registry_id,governors,trust,publishers,publication_id)
    try:
        with closing(segments._connect(path,not write)) as ext:
            ext.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with closing(segments._connect(local,True)) as src:
                src.execute("BEGIN")
                state = admission._replay(src,g,context,head,count)
                actual = tuple(pin for (pin,) in src.execute(
                    "SELECT event_digest FROM admission_events ORDER BY sequence"))
                yield ext,src,g,p,context,pc,actual,state
                ext.execute("COMMIT")
                src.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("admission publication transaction unavailable") from exc


def _classify(actual,published):
    common = min(len(actual),len(published))
    if actual[:common]!=published[:common]:
        return "QUARANTINE_CONFLICTING_ADMISSION_HISTORIES"
    if len(published)>len(actual):
        return "QUARANTINE_ADMISSION_PUBLICATION_AHEAD"
    if len(published)<len(actual):
        return "LOCAL_ADMISSION_AWAITS_PUBLICATION"
    return "VERIFIED_MATCHING_ADMISSION_PUBLICATION"


def _summary(state):
    return {"active_recipients":len(state["active"]),
            "revoked_recipients":len(state["revoked"]),
            "reserved_sessions":len(state["sessions"]),
            "completed_sessions":len(state["receipts"])}


def inspect_publication(path,registry_id,governors,trust,publishers,publication_id,
                        receipt_head,receipt_count):
    """Independent signed event replay; not verification of stored ciphertext."""
    g,p,context,pc = _policy(registry_id,governors,trust,publishers,publication_id)
    try:
        with closing(segments._connect(path,True)) as con:
            con.execute("BEGIN")
            history,state = _replay(con,g,p,context,pc,receipt_head,receipt_count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("admission publication inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_ADMISSION_TESTIMONY",
            "event_head":history[-1] if history else ZERO,"event_count":receipt_count,
            "receipt_head":receipt_head,**_summary(state),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def reconcile(path,local,registry_id,governors,trust,publishers,publication_id,head,count,
              receipt_head,receipt_count):
    with _sources(path,local,registry_id,governors,trust,publishers,publication_id,head,count,False) as data:
        ext,_,g,p,context,pc,actual,state = data
        published,remote = _replay(ext,g,p,context,pc,receipt_head,receipt_count)
        status = _classify(actual,published)
    return {"status":status,"local_count":count,"published_count":receipt_count,
            "local_state":_summary(state),"published_state":_summary(remote),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def publish(path,local,registry_id,governors,trust,publishers,publication_id,head,count,
            receipt_head,receipt_count,keys):
    with _sources(path,local,registry_id,governors,trust,publishers,publication_id,head,count,True) as data:
        ext,src,g,p,context,pc,actual,_ = data
        bundle._signers(keys,p)
        published,_ = _replay(ext,g,p,context,pc,receipt_head,receipt_count)
        if _classify(actual,published)!="LOCAL_ADMISSION_AWAITS_PUBLICATION":
            raise EvidenceRejected("compatible unpublished admission event required")
        seq = receipt_count+1
        event_pin,event = src.execute(
            "SELECT event_digest,payload FROM admission_events WHERE sequence=?",(seq,)).fetchone()
        receipt = bundle._signed(_body(pc,seq,receipt_head,event_pin,p),keys)
        pin = digest(receipt)
        ext.execute("INSERT INTO admission_publications VALUES (?,?,?,?,?)",
                    (seq,pin,event_pin,event,receipt))
        checked,_ = _replay(ext,g,p,context,pc,pin,seq)
        if checked!=actual[:seq]:
            raise EvidenceRejected("admission publication prefix mismatch")
    return {"status":"LOCAL_ADMISSION_PUBLICATION_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_head":pin,"receipt_count":seq,"event_digest":event_pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_receipt(path,local,registry_id,governors,trust,publishers,publication_id,head,count,
                    prior_head,prior_count,expected_event_digest):
    admission._anchor(prior_head,prior_count)
    check_hex(expected_event_digest)
    with _sources(path,local,registry_id,governors,trust,publishers,publication_id,head,count,False) as data:
        ext,_,g,p,context,pc,actual,_ = data
        seq = prior_count+1
        row = ext.execute("SELECT receipt_digest,event_digest,receipt FROM admission_publications "
                          "WHERE sequence=?",(seq,)).fetchone()
        if row is None or row[1]!=expected_event_digest:
            raise EvidenceRejected("expected committed admission receipt unavailable")
        pin,event_pin,receipt = row
        published,_ = _replay(ext,g,p,context,pc,pin,seq)
        signed = anchors._read(receipt,pin,FIELDS,p)
        if (signed["previous_receipt"]!=prior_head or len(actual)<seq or published!=actual[:seq]):
            raise EvidenceRejected("recovered admission receipt lacks compatible evidence")
    return {"status":"RECOVERED_ADMISSION_RECEIPT_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_head":pin,"receipt_count":seq,"event_digest":event_pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
