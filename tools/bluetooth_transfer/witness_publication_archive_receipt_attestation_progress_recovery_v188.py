"""v18.8 independent recovery testimony with durable historical snapshots.

All original incidents remain independently pinned. Recovery never lifts
quarantine or authorizes execution. Separate reference SQLite ledger.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_progress_quarantine_v187 as archive

publication = archive.publication
anchors = archive.anchors
bundle = archive.bundle
VERSION = "PALACO-BT-CI-PROGRESS-RECOVERY-ATTESTATION-V1"
FIELDS = archive.PINS | {"version","context_digest","sequence","previous_digest","nonce",
    "archive_head","archive_count","local_snapshot_digest","publication_snapshot_digest",
    "reviewer_ids","quarantine","decision","authorization","signatures"}
MAX_RECORDS = 128
SCHEMA = """CREATE TABLE recovery_attestations (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 local_snapshot BLOB NOT NULL,
 publication_snapshot BLOB NOT NULL
);"""


def _policy(policy,auditors,reviewers):
    g,w,p,a,_,context = archive._policy(policy,auditors)
    reviewers = bundle._roster(reviewers)
    if set(reviewers) & (set(g)|set(w)|set(p)|set(a)):
        raise EvidenceRejected("recovery reviewers overlap prior evidence roles")
    return reviewers,digest(serialize({"version":VERSION,"archive_context":context,
                                      "reviewers":sorted(reviewers)}))


def _anchor(head,count):
    archive.ledger._anchor(head,count)
    if count > MAX_RECORDS:
        raise EvidenceRejected("recovery register capacity exceeded")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("recovery destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","recovery_attestations",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected recovery schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected recovery journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > archive.MAX_DB):
        raise EvidenceRejected("recovery store oversized")


def _incidents(con,policy,auditors,reviewers,head,count):
    records = archive._replay(con,policy,auditors,head,count)
    if not records:
        raise EvidenceRejected("nonempty pinned incident archive required")
    # Verify reviewer separation against historical local devices, including
    # those present only in an archived fork. The incident quorum is checked
    # by archive._replay, not replaced by this additional replay.
    for seq,local,external in con.execute(
            "SELECT sequence,local_snapshot,publication_snapshot FROM incidents ORDER BY sequence"):
        original = records[seq-1]
        evidence,_,_ = archive._compare(policy,reviewers,
            {k:original[k] for k in archive.PINS},local,external)
        if serialize(evidence) != serialize({k:original[k] for k in archive.EVIDENCE}):
            raise EvidenceRejected("reviewer replay disagrees with incident")
    return records


def _assessment(policy,auditors,reviewers,pins,records,local,external,prior):
    evidence,registry_heads,receipt_heads = archive._compare(policy,reviewers,pins,local,external)
    # Also preserve auditor role separation for the recovered state.
    checked,_,_ = archive._compare(policy,auditors,pins,local,external)
    if evidence != checked or evidence["classification"] != "VERIFIED_MATCHING_PROGRESS_PUBLICATION":
        raise EvidenceRejected("current recovery snapshots disagree")
    for old in records:
        if (pins["progress_count"] < max(old["progress_count"],old["receipt_count"])
                or registry_heads.get(old["count"]) != old["head"]
                or receipt_heads.get(old["receipt_count"]) != old["receipt_head"]):
            raise EvidenceRejected("recovery replaces historical incident anchors")
    if prior is not None:
        if (pins["progress_count"] < prior["progress_count"]
                or registry_heads.get(prior["count"]) != prior["head"]
                or receipt_heads.get(prior["receipt_count"]) != prior["receipt_head"]):
            raise EvidenceRejected("prior recovery anchors replaced")


def _body(context,seq,previous,nonce,pins,archive_head,archive_count,local,external,reviewers):
    _anchor(previous,seq-1)
    if not 1 <= seq <= MAX_RECORDS:
        raise EvidenceRejected("recovery capacity exceeded")
    archive._anchor(archive_head,archive_count)
    if not archive_count:
        raise EvidenceRejected("nonempty incident history required")
    check_hex(nonce)
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"nonce":nonce,**pins,"archive_head":archive_head,
            "archive_count":archive_count,"local_snapshot_digest":digest(local),
            "publication_snapshot_digest":digest(external),"reviewer_ids":sorted(reviewers),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _prefix(records,head,count):
    archive._anchor(head,count)
    if not 1 <= count <= len(records) or digest(serialize(records[count-1])) != head:
        raise EvidenceRejected("historical incident prefix replaced")
    return records[:count]


def _advance(prior,archive_count,pins):
    if prior is not None and (archive_count < prior["archive_count"] or
            (archive_count,pins["count"],pins["progress_count"]) ==
            (prior["archive_count"],prior["count"],prior["progress_count"])):
        raise EvidenceRejected("recovery history did not advance")


def _replay(con,policy,auditors,reviewers,context,records,head,count):
    _anchor(head,count)
    _schema(con)
    previous,prior,seen = ZERO,None,0
    nonces = set()
    for seq,(number,pin,nonce,raw,local,external) in enumerate(con.execute(
            "SELECT sequence,record_digest,nonce,payload,local_snapshot,publication_snapshot "
            "FROM recovery_attestations ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq > count or number != seq:
            raise EvidenceRejected("recovery sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,reviewers)
        for blob,field in ((local,"local_snapshot_digest"),(external,"publication_snapshot_digest")):
            if (type(blob) is not bytes or not 0 < len(blob) <= archive.MAX_SNAPSHOT
                    or digest(blob) != doc[field]):
                raise EvidenceRejected("recovery snapshot replaced")
        pins = {k:doc[k] for k in archive.PINS}
        historical = _prefix(records,doc["archive_head"],doc["archive_count"])
        _advance(prior,doc["archive_count"],pins)
        _assessment(policy,auditors,reviewers,pins,historical,local,external,prior)
        anchors._equal(doc,_body(context,seq,previous,doc["nonce"],pins,doc["archive_head"],
                               doc["archive_count"],local,external,reviewers))
        if nonce != doc["nonce"] or nonce in nonces:
            raise EvidenceRejected("recovery nonce replay")
        nonces.add(nonce)
        previous,prior,seen = pin,doc,seq
    if seen != count or previous != head:
        raise EvidenceRejected("recovery rollback or split history")
    return prior


def inspect(path,incident_path,policy,auditors,reviewers,archive_head,archive_count,head,count):
    publication._separate(path,incident_path)
    reviewers,context = _policy(policy,auditors,reviewers)
    try:
        with closing(archive._connect(incident_path,True)) as incidents:
            incidents.execute("BEGIN")
            records = _incidents(incidents,policy,auditors,reviewers,archive_head,archive_count)
            with closing(archive._connect(path,True)) as con:
                con.execute("BEGIN")
                prior = _replay(con,policy,auditors,reviewers,context,records,head,count)
                con.execute("COMMIT")
            incidents.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("historical recovery inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_RECOVERY_HISTORY","head":head,"count":count,
            "covered_incidents":0 if prior is None else prior["archive_count"],
            "current_incidents":archive_count,
            "complete_coverage":prior is not None and prior["archive_count"] == archive_count,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def append(path,incident_path,source,auditors,reviewers,keys,archive_head,archive_count,
           prior_head,prior_count,nonce):
    policy,pins = archive._source(path,source)
    for other in (path,source["local"],source["path"]):
        publication._separate(incident_path,other)
    reviewers,context = _policy(policy,auditors,reviewers)
    bundle._signers(keys,reviewers)
    _anchor(prior_head,prior_count)
    try:
        # Keep the incident snapshot pinned for the complete append.
        with closing(archive._connect(incident_path,True)) as incidents:
            incidents.execute("BEGIN")
            records = _incidents(incidents,policy,auditors,reviewers,archive_head,archive_count)
            with closing(archive._connect(path,False)) as con:
                con.execute("BEGIN IMMEDIATE")
                prior = _replay(con,policy,auditors,reviewers,context,records,prior_head,prior_count)
                _advance(prior,archive_count,pins)
                local,external = archive._snapshot(source["local"]),archive._snapshot(source["path"])
                _assessment(policy,auditors,reviewers,pins,records,local,external,prior)
                body = _body(context,prior_count+1,prior_head,nonce,pins,archive_head,archive_count,
                             local,external,reviewers)
                raw = bundle._signed(body,keys)
                pin = digest(raw)
                con.execute("INSERT INTO recovery_attestations VALUES (?,?,?,?,?,?)",
                            (prior_count+1,pin,nonce,raw,local,external))
                _replay(con,policy,auditors,reviewers,context,records,pin,prior_count+1)
                con.execute("COMMIT")
            incidents.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic recovery archival denied") from exc
    return {"status":"LOCAL_RECOVERY_ATTESTATION_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"quarantine":True,"decision":"HOLD","authorization":"DENY"}
