"""v18.9 recovery publication with mandatory incident-prefix verification.

Separate reference receipt journal. Published attestations are signed
testimony; original snapshots remain necessary for full historical replay.
No quarantine release, external network service or distributed transaction.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_progress_recovery_v188 as recovery

archive = recovery.archive
anchors = recovery.anchors
bundle = recovery.bundle
VERSION = "PALACO-BT-CI-RECOVERY-PUBLICATION-V1"
FIELDS = {"version","context_digest","sequence","previous_receipt","recovery_digest",
          "archive_head","archive_count","publisher_ids","quarantine","decision",
          "authorization","signatures"}
SCHEMA = """CREATE TABLE recovery_publications (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 recovery_digest TEXT NOT NULL UNIQUE,
 attestation BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""


def _policy(policy,auditors,reviewers,publishers,publication_id):
    r,context = recovery._policy(policy,auditors,reviewers)
    p = bundle._roster(publishers)
    g,w,old,a,_,_ = archive._policy(policy,auditors)
    if set(p) & (set(g)|set(w)|set(old)|set(a)|set(r)):
        raise EvidenceRejected("recovery publication role overlap")
    check_hex(publication_id)
    return r,p,context,digest(serialize({"version":VERSION,"recovery_context":context,
                                   "publication_id":publication_id,"publishers":sorted(p)}))


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("recovery publication destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","recovery_publications",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected recovery publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected publication journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > archive.MAX_DB):
        raise EvidenceRejected("recovery publication oversized")


def _body(context,seq,previous,pin,doc,publishers):
    recovery._anchor(previous,seq-1)
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_receipt":previous,"recovery_digest":pin,
            "archive_head":doc["archive_head"],"archive_count":doc["archive_count"],
            "publisher_ids":sorted(publishers),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _replay(con,r,p,rc,pc,records,head,count):
    recovery._anchor(head,count)
    _schema(con)
    previous,prior,seen = ZERO,None,0
    history,nonces = [],set()
    for seq,(number,pin,rpin,raw,receipt) in enumerate(con.execute(
            "SELECT sequence,receipt_digest,recovery_digest,attestation,receipt "
            "FROM recovery_publications ORDER BY sequence LIMIT ?",(recovery.MAX_RECORDS+1,)),1):
        if seq > count or seq != number:
            raise EvidenceRejected("recovery publication sequence mismatch")
        doc = anchors._read(raw,rpin,recovery.FIELDS,r)
        if (doc["version"] != recovery.VERSION or doc["context_digest"] != rc
                or type(doc["sequence"]) is not int or doc["sequence"] != seq
                or doc["previous_digest"] != (history[-1] if history else ZERO)
                or doc["reviewer_ids"] != sorted(r) or doc["quarantine"] is not True
                or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
            raise EvidenceRejected("published recovery context mismatch")
        for field in ("nonce","local_snapshot_digest","publication_snapshot_digest"):
            check_hex(doc[field])
        pins = {k:doc[k] for k in archive.PINS}
        archive.registry._anchor(pins["head"],pins["count"])
        archive.ledger._anchor(pins["progress_head"],pins["progress_count"])
        archive.ledger._anchor(pins["receipt_head"],pins["receipt_count"])
        if pins["progress_count"] != pins["receipt_count"]:
            raise EvidenceRejected("published recovery is not matching")
        recovery._prefix(records,doc["archive_head"],doc["archive_count"])
        recovery._advance(prior,doc["archive_count"],pins)
        if prior is not None and (pins["count"] < prior["count"]
                or pins["progress_count"] < prior["progress_count"]):
            raise EvidenceRejected("published recovery anchor rollback")
        if doc["nonce"] in nonces:
            raise EvidenceRejected("published recovery nonce replay")
        signed = anchors._read(receipt,pin,FIELDS,p)
        anchors._equal(signed,_body(pc,seq,previous,rpin,doc,p))
        nonces.add(doc["nonce"])
        history.append(rpin)
        previous,prior,seen = pin,doc,seq
    if seen != count or previous != head:
        raise EvidenceRejected("recovery publication rollback or split history")
    return tuple(history)


@contextmanager
def _sources(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
             archive_head,archive_count,head,count,write):
    for first,second in ((path,local),(path,incident_path),(local,incident_path)):
        archive.publication._separate(first,second)
    r,p,rc,pc = _policy(policy,auditors,reviewers,publishers,publication_id)
    # Lock order: external journal, incident archive, recovery ledger.
    try:
        with closing(archive._connect(path,not write)) as ext:
            ext.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with closing(archive._connect(incident_path,True)) as incidents:
                incidents.execute("BEGIN")
                records = recovery._incidents(incidents,policy,auditors,r,archive_head,archive_count)
                # Additional historical role separation for new publishers.
                recovery._incidents(incidents,policy,auditors,p,archive_head,archive_count)
                with closing(archive._connect(local,True)) as src:
                    src.execute("BEGIN")
                    latest = recovery._replay(src,policy,auditors,r,rc,records,head,count)
                    actual = []
                    for seq,pin,raw,local_blob,external_blob in src.execute(
                            "SELECT sequence,record_digest,payload,local_snapshot,publication_snapshot "
                            "FROM recovery_attestations ORDER BY sequence"):
                        doc = anchors._read(raw,pin,recovery.FIELDS,r)
                        archive._compare(policy,p,{k:doc[k] for k in archive.PINS},
                                         local_blob,external_blob)
                        actual.append(pin)
                    yield ext,src,r,p,rc,pc,records,tuple(actual),latest
                    ext.execute("COMMIT")
                    src.execute("COMMIT")
                incidents.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("recovery publication transaction denied") from exc


def _classify(actual,published,latest,archive_count):
    n = min(len(actual),len(published))
    if actual[:n] != published[:n]:
        return "QUARANTINE_CONFLICTING_RECOVERY_PUBLICATIONS"
    if len(published) > len(actual):
        return "QUARANTINE_RECOVERY_PUBLICATION_AHEAD"
    if latest is None or latest["archive_count"] != archive_count:
        return "QUARANTINE_RECOVERY_COVERAGE_INCOMPLETE"
    if len(published) < len(actual):
        return "LOCAL_RECOVERY_AWAITS_PUBLICATION"
    return "VERIFIED_MATCHING_RECOVERY_PUBLICATION"


def reconcile(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
              archive_head,archive_count,head,count,receipt_head,receipt_count):
    with _sources(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
                  archive_head,archive_count,head,count,False) as data:
        ext,_,r,p,rc,pc,records,actual,latest = data
        published = _replay(ext,r,p,rc,pc,records,receipt_head,receipt_count)
        status = _classify(actual,published,latest,archive_count)
    return {"status":status,"local_count":count,"published_count":receipt_count,
            "covered_incidents":0 if latest is None else latest["archive_count"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def publish(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
            archive_head,archive_count,head,count,receipt_head,receipt_count,keys):
    with _sources(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
                  archive_head,archive_count,head,count,True) as data:
        ext,src,r,p,rc,pc,records,actual,latest = data
        bundle._signers(keys,p)
        published = _replay(ext,r,p,rc,pc,records,receipt_head,receipt_count)
        if _classify(actual,published,latest,archive_count) != "LOCAL_RECOVERY_AWAITS_PUBLICATION":
            raise EvidenceRejected("compatible recovery and complete incident coverage required")
        seq = receipt_count+1
        pin,raw = src.execute("SELECT record_digest,payload FROM recovery_attestations WHERE sequence=?",
                              (seq,)).fetchone()
        doc = anchors._read(raw,pin,recovery.FIELDS,r)
        receipt = bundle._signed(_body(pc,seq,receipt_head,pin,doc,p),keys)
        rpin = digest(receipt)
        ext.execute("INSERT INTO recovery_publications VALUES (?,?,?,?,?)",(seq,rpin,pin,raw,receipt))
        if _replay(ext,r,p,rc,pc,records,rpin,seq) != actual[:seq]:
            raise EvidenceRejected("recovery publication prefix mismatch")
    return {"status":"LOCAL_RECOVERY_PUBLICATION_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_head":rpin,"receipt_count":seq,"recovery_digest":pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_receipt(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
                    archive_head,archive_count,head,count,prior_head,prior_count,expected_recovery_digest):
    recovery._anchor(prior_head,prior_count)
    check_hex(expected_recovery_digest)
    with _sources(path,local,incident_path,policy,auditors,reviewers,publishers,publication_id,
                  archive_head,archive_count,head,count,False) as data:
        ext,_,r,p,rc,pc,records,actual,latest = data
        seq = prior_count+1
        row = ext.execute("SELECT receipt_digest,recovery_digest,receipt FROM recovery_publications "
                          "WHERE sequence=?",(seq,)).fetchone()
        if row is None or row[1] != expected_recovery_digest:
            raise EvidenceRejected("expected committed recovery receipt unavailable")
        rpin,pin,receipt = row
        published = _replay(ext,r,p,rc,pc,records,rpin,seq)
        signed = anchors._read(receipt,rpin,FIELDS,p)
        if (signed["previous_receipt"] != prior_head or published != actual[:seq]
                or len(actual)<seq or latest is None or latest["archive_count"] != archive_count):
            raise EvidenceRejected("recovered receipt lacks compatible current evidence")
    return {"status":"RECOVERED_RECOVERY_RECEIPT_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_head":rpin,"receipt_count":seq,"recovery_digest":pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
