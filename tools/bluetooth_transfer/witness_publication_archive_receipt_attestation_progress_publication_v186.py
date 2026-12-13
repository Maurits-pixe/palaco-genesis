"""v18.6 independent reference publication of committed progress deltas.

A separate SQLite receipt journal preserves each signed v18.5 delta.
An independently retained receipt pin is mandatory; local and publication
transactions are deliberately not represented as a distributed atomic commit.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_anchored_writes_v185 as ledger

anchors = ledger.anchors
registry = ledger.registry
transfer = ledger.transfer
bundle = ledger.bundle
VERSION = "PALACO-BT-CI-PROGRESS-PUBLICATION-RECEIPT-V1"
FIELDS = {"version","context_digest","sequence","previous_receipt","progress_digest",
          "registry_head","registry_count","publisher_ids","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE progress_publications (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 progress_digest TEXT NOT NULL UNIQUE,
 delta BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""
MAX_DB = transfer.MAX_DB


def _policy(registry_id,governors,witnesses,publishers,migration_pin,publication_id):
    g,w = anchors._policy(registry_id,governors,witnesses)
    p = bundle._roster(publishers)
    if set(p) & (set(g)|set(w)):
        raise EvidenceRejected("publication quorum overlaps registry or progress witnesses")
    check_hex(migration_pin)
    check_hex(publication_id)
    context = digest(serialize({"version":VERSION,"registry_id":registry_id,
        "migration_pin":migration_pin,"publication_id":publication_id,
        "governors":sorted(g),"witnesses":sorted(w),"publishers":sorted(p)}))
    return g,w,p,context


def _separate(path,local):
    if (not isinstance(path,Path) or not isinstance(local,Path)
            or path.resolve() == local.resolve()
            or (path.exists() and local.exists() and path.samefile(local))):
        raise EvidenceRejected("independent publication store required")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("publication destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","progress_publications",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected publication journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("publication store capacity exceeded")


def _body(context,seq,previous,delta_pin,doc,publishers):
    ledger._anchor(previous,seq-1)
    check_hex(delta_pin)
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_receipt":previous,"progress_digest":delta_pin,
            "registry_head":doc["registry_head"],"registry_count":doc["registry_count"],
            "publisher_ids":sorted(publishers),"decision":"HOLD","authorization":"DENY"}


def _replay(con,context,migration_pin,w,p,head,count):
    ledger._anchor(head,count)
    _schema(con)
    previous,delta_previous,seen,registry_count = ZERO,ZERO,0,0
    history = []
    for seq,(number,pin,delta_pin,raw,receipt) in enumerate(con.execute(
            "SELECT sequence,receipt_digest,progress_digest,delta,receipt FROM progress_publications "
            "ORDER BY sequence LIMIT ?",(ledger.MAX_RECORDS+1,)),1):
        if seq > count or number != seq:
            raise EvidenceRejected("publication sequence differs from independent anchor")
        doc = anchors._read(raw,delta_pin,ledger.FIELDS,w)
        expected = ledger._body(migration_pin,seq,delta_previous,doc["registry_head"],
            doc["registry_count"],doc["transcript"],doc["header_digest"],
            doc["action"],doc["index"],doc["payload_digest"],w)
        anchors._equal(doc,expected)
        if doc["registry_count"] < registry_count:
            raise EvidenceRejected("published registry anchor rolled back")
        signed = anchors._read(receipt,pin,FIELDS,p)
        anchors._equal(signed,_body(context,seq,previous,delta_pin,doc,p))
        previous,delta_previous,seen,registry_count = pin,delta_pin,seq,doc["registry_count"]
        history.append(delta_pin)
    if seen != count or previous != head:
        raise EvidenceRejected("publication rollback or conflicting receipt head")
    return tuple(history)


def _local(con,registry_id,g,w,p,head,count,migration_pin,progress_head,progress_count):
    state = ledger._replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count)
    if set(p) & (set(state["active"])|state["revoked"]):
        raise EvidenceRejected("publication keys overlap historical device roles")
    return tuple(row[0] for row in con.execute(
        "SELECT record_digest FROM progress_deltas ORDER BY sequence"))


def reconcile(path,local,registry_id,governors,witnesses,publishers,migration_pin,
              publication_id,head,count,progress_head,progress_count,receipt_head,receipt_count):
    _separate(path,local)
    g,w,p,context = _policy(registry_id,governors,witnesses,publishers,migration_pin,publication_id)
    try:
        with closing(transfer._connect(path,True)) as external:
            external.execute("BEGIN")
            published = _replay(external,context,migration_pin,w,p,receipt_head,receipt_count)
            with closing(transfer._connect(local,True)) as source:
                source.execute("BEGIN")
                actual = _local(source,registry_id,g,w,p,head,count,migration_pin,progress_head,progress_count)
                shared = min(len(actual),len(published))
                if actual[:shared] != published[:shared]:
                    status = "QUARANTINE_CONFLICTING_PROGRESS_HISTORIES"
                elif len(published) > len(actual):
                    status = "QUARANTINE_PUBLICATION_AHEAD"
                elif len(published) < len(actual):
                    status = "LOCAL_COMMIT_AWAITS_PUBLICATION"
                else:
                    status = "VERIFIED_MATCHING_PROGRESS_PUBLICATION"
                source.execute("COMMIT")
            external.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("publication reconciliation unavailable") from exc
    return {"status":status,"local_count":progress_count,"published_count":receipt_count,
            "published_progress_head":published[-1] if published else ZERO,
            "receipt_head":receipt_head,"quarantine":status.startswith("QUARANTINE"),
            "decision":"HOLD","authorization":"DENY"}


def publish(path,local,registry_id,governors,witnesses,publishers,keys,migration_pin,
            publication_id,head,count,progress_head,progress_count,receipt_head,receipt_count):
    """Publish exactly the next committed delta, including after interrupted commit."""
    _separate(path,local)
    g,w,p,context = _policy(registry_id,governors,witnesses,publishers,migration_pin,publication_id)
    bundle._signers(keys,p)
    try:
        with closing(transfer._connect(path,False)) as external:
            external.execute("BEGIN IMMEDIATE")
            published = _replay(external,context,migration_pin,w,p,receipt_head,receipt_count)
            with closing(transfer._connect(local,True)) as source:
                source.execute("BEGIN")
                actual = _local(source,registry_id,g,w,p,head,count,migration_pin,progress_head,progress_count)
                if len(actual) <= len(published) or actual[:len(published)] != published:
                    raise EvidenceRejected("no compatible unpublished progress successor")
                seq = receipt_count+1
                row = source.execute("SELECT record_digest,payload FROM progress_deltas WHERE sequence=?",
                                     (seq,)).fetchone()
                if row is None or row[0] != actual[seq-1]:
                    raise EvidenceRejected("committed delta unavailable")
                delta_pin,raw = row
                doc = anchors._read(raw,delta_pin,ledger.FIELDS,w)
                receipt = bundle._signed(_body(context,seq,receipt_head,delta_pin,doc,p),keys)
                pin = digest(receipt)
                external.execute("INSERT INTO progress_publications VALUES (?,?,?,?,?)",
                                 (seq,pin,delta_pin,raw,receipt))
                if _replay(external,context,migration_pin,w,p,pin,seq) != actual[:seq]:
                    raise EvidenceRejected("publication prefix mismatch")
                external.execute("COMMIT")
                source.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic reference publication denied") from exc
    return {"status":"LOCAL_PUBLICATION_RECEIPT_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_head":pin,"receipt_count":seq,
            "progress_digest":delta_pin,"decision":"HOLD","authorization":"DENY"}


def recover_receipt(path,registry_id,governors,witnesses,publishers,migration_pin,
                    publication_id,prior_head,prior_count,expected_progress_digest):
    """Recover a single already committed receipt; never sign or advance a pin.

    The expected delta digest must be independently supplied. The caller must
    separately reconcile the local store and decide whether to retain the pin.
    """
    g,w,p,context = _policy(registry_id,governors,witnesses,publishers,migration_pin,publication_id)
    ledger._anchor(prior_head,prior_count)
    check_hex(expected_progress_digest)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            _schema(con)
            seq = prior_count+1
            row = con.execute("SELECT receipt_digest,progress_digest,receipt FROM progress_publications "
                              "WHERE sequence=?",(seq,)).fetchone()
            if row is None or row[1] != expected_progress_digest:
                raise EvidenceRejected("expected committed publication receipt unavailable")
            pin,delta_pin,receipt = row
            history = _replay(con,context,migration_pin,w,p,pin,seq)
            signed = anchors._read(receipt,pin,FIELDS,p)
            if signed["previous_receipt"] != prior_head or history[-1] != expected_progress_digest:
                raise EvidenceRejected("recovered receipt not bound to prior anchor")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("publication receipt recovery unavailable") from exc
    return {"status":"RECOVERED_RECEIPT_REQUIRES_INDEPENDENT_RECONCILIATION",
            "receipt":receipt,"receipt_head":pin,"receipt_count":seq,
            "progress_digest":delta_pin,"decision":"HOLD","authorization":"DENY"}
