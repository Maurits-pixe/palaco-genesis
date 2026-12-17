"""v18.7 durable quarantine archive with original snapshot replay.

Two trusted auditors sign a chained incident record. Exact source snapshots
are retained; independent archive anchors are required. No release API.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import time

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_progress_publication_v186 as publication

ledger = publication.ledger
anchors = publication.anchors
registry = publication.registry
transfer = publication.transfer
bundle = publication.bundle
VERSION = "PALACO-BT-CI-PROGRESS-QUARANTINE-ARCHIVE-V1"
POLICY = {"registry_id","governors","witnesses","publishers","migration_pin","publication_id"}
PINS = {"head","count","progress_head","progress_count","receipt_head","receipt_count"}
SOURCE_FIELDS = POLICY | PINS | {"path","local"}
EVIDENCE = PINS | {"classification","common_count","published_progress_head"}
FIELDS = EVIDENCE | {"version","context_digest","sequence","previous_digest","nonce",
                    "incident_digest","local_snapshot_digest","publication_snapshot_digest",
                    "auditor_ids","quarantine","decision","authorization","signatures"}
CONFLICTS = {"QUARANTINE_CONFLICTING_PROGRESS_HISTORIES","QUARANTINE_PUBLICATION_AHEAD"}
MAX_DB = 256*1024*1024
MAX_SNAPSHOT = 64*1024*1024
MAX_RECORDS = 128
SCHEMA = """CREATE TABLE incidents (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 incident_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 local_snapshot BLOB NOT NULL,
 publication_snapshot BLOB NOT NULL
);"""


def _policy(policy,auditors):
    if type(policy) is not dict or set(policy) != POLICY:
        raise EvidenceRejected("exact independently trusted publication policy required")
    g,w,p,context = publication._policy(**policy)
    a = bundle._roster(auditors)
    if set(a) & (set(g)|set(w)|set(p)):
        raise EvidenceRejected("incident auditors overlap publication roles")
    pin = digest(serialize({"version":VERSION,"publication_context":context,
                           "auditors":sorted(a)}))
    return g,w,p,a,context,pin


def _anchor(head,count):
    ledger._anchor(head,count)
    if count > MAX_RECORDS:
        raise EvidenceRejected("incident archive capacity exceeded")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("incident destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _connect(path,read_only):
    if (not isinstance(path,Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("incident store unavailable")
    mode = "ro" if read_only else "rw"
    con = sqlite3.connect(path.resolve().as_uri()+"?mode="+mode,uri=True,
                          isolation_level=None,timeout=30)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON" if read_only else "PRAGMA synchronous=FULL")
        return con
    except Exception:
        con.close()
        raise


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","incidents",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected incident schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected incident journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("incident archive oversized")


def _snapshot(path):
    """Bounded SQLite backup; verification uses only the resulting bytes."""
    if not isinstance(path,Path) or not path.is_file() or path.stat().st_size > MAX_SNAPSHOT:
        raise EvidenceRejected("source snapshot capacity exceeded")
    deadline = time.monotonic()+15
    with closing(transfer._connect(path,True)) as source, tempfile.TemporaryDirectory() as tmp:
        size = source.execute("PRAGMA page_size").fetchone()[0]
        if source.execute("PRAGMA page_count").fetchone()[0]*size > MAX_SNAPSHOT:
            raise EvidenceRejected("source snapshot capacity exceeded")
        dest = Path(tmp)/"snapshot.sqlite"
        def progress(status,remaining,total):
            if time.monotonic() > deadline or total*size > MAX_SNAPSHOT:
                raise EvidenceRejected("snapshot time or size budget exceeded")
        with closing(sqlite3.connect(dest)) as target:
            source.backup(target,pages=128,progress=progress,sleep=0.01)
        if not 0 < dest.stat().st_size <= MAX_SNAPSHOT:
            raise EvidenceRejected("invalid snapshot size")
        return dest.read_bytes()


def _compare(policy,auditors,pins,local_blob,publication_blob):
    g,w,p,a,context,_ = _policy(policy,auditors)
    if type(pins) is not dict or set(pins) != PINS:
        raise EvidenceRejected("exact independent source anchors required")
    for blob in (local_blob,publication_blob):
        if type(blob) is not bytes or not 0 < len(blob) <= MAX_SNAPSHOT:
            raise EvidenceRejected("invalid archived snapshot")
    registry._anchor(pins["head"],pins["count"])
    ledger._anchor(pins["progress_head"],pins["progress_count"])
    ledger._anchor(pins["receipt_head"],pins["receipt_count"])
    with tempfile.TemporaryDirectory() as tmp:
        local,external = Path(tmp)/"local.sqlite",Path(tmp)/"publication.sqlite"
        local.write_bytes(local_blob)
        external.write_bytes(publication_blob)
        with closing(transfer._connect(external,True)) as ext, closing(transfer._connect(local,True)) as src:
            ext.execute("BEGIN")
            src.execute("BEGIN")
            published = publication._replay(ext,context,policy["migration_pin"],w,p,
                                            pins["receipt_head"],pins["receipt_count"])
            actual = publication._local(src,policy["registry_id"],g,w,p,pins["head"],pins["count"],
                                  policy["migration_pin"],pins["progress_head"],pins["progress_count"])
            state = registry._read_events(src,policy["registry_id"],g,pins["head"],pins["count"],
                                          ledger.gate._body,ledger.gate._apply)
            if set(a) & (set(state["active"])|state["revoked"]):
                raise EvidenceRejected("incident auditors overlap historical devices")
            common = 0
            for x,y in zip(actual,published):
                if x != y:
                    break
                common += 1
            if common < min(len(actual),len(published)):
                status = "QUARANTINE_CONFLICTING_PROGRESS_HISTORIES"
            elif len(published) > len(actual):
                status = "QUARANTINE_PUBLICATION_AHEAD"
            elif len(actual) > len(published):
                status = "LOCAL_COMMIT_AWAITS_PUBLICATION"
            else:
                status = "VERIFIED_MATCHING_PROGRESS_PUBLICATION"
            registry_heads = {0:ZERO,**{n:h for n,h in src.execute(
                "SELECT sequence,event_digest FROM device_events")}}
            receipt_heads = {0:ZERO,**{n:h for n,h in ext.execute(
                "SELECT sequence,receipt_digest FROM progress_publications")}}
            src.execute("COMMIT")
            ext.execute("COMMIT")
    evidence = {**pins,"classification":status,"common_count":common,
                "published_progress_head":published[-1] if published else ZERO}
    return evidence,registry_heads,receipt_heads


def _body(context,seq,previous,nonce,evidence,local_blob,publication_blob,auditors):
    _anchor(previous,seq-1)
    if not 1 <= seq <= MAX_RECORDS or set(evidence) != EVIDENCE:
        raise EvidenceRejected("invalid incident sequence or evidence")
    check_hex(nonce)
    if evidence["classification"] not in CONFLICTS:
        raise EvidenceRejected("only verified conflicting histories may be archived")
    incident = digest(serialize({"context":context,"evidence":evidence}))
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"nonce":nonce,"incident_digest":incident,**evidence,
            "local_snapshot_digest":digest(local_blob),"publication_snapshot_digest":digest(publication_blob),
            "auditor_ids":sorted(auditors),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,policy,auditors,head,count):
    _anchor(head,count)
    _,_,_,a,_,context = _policy(policy,auditors)
    _schema(con)
    previous,seen = ZERO,0
    nonces,incidents,records = set(),set(),[]
    for seq,(number,pin,incident,nonce,raw,local_blob,publication_blob) in enumerate(con.execute(
            "SELECT sequence,record_digest,incident_digest,nonce,payload,local_snapshot,publication_snapshot "
            "FROM incidents ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq > count or number != seq:
            raise EvidenceRejected("incident archive count mismatch")
        doc = anchors._read(raw,pin,FIELDS,a)
        # Reject snapshot replacement before expensive replay.
        if (type(local_blob) is not bytes or type(publication_blob) is not bytes
                or len(local_blob)>MAX_SNAPSHOT or len(publication_blob)>MAX_SNAPSHOT
                or digest(local_blob)!=doc["local_snapshot_digest"]
                or digest(publication_blob)!=doc["publication_snapshot_digest"]):
            raise EvidenceRejected("archived source snapshot replaced")
        evidence,_,_ = _compare(policy,a,{k:doc[k] for k in PINS},local_blob,publication_blob)
        expected = _body(context,seq,previous,doc["nonce"],evidence,local_blob,publication_blob,a)
        anchors._equal(doc,expected)
        if incident != doc["incident_digest"] or nonce != doc["nonce"] or nonce in nonces or incident in incidents:
            raise EvidenceRejected("incident index or replay mismatch")
        nonces.add(nonce)
        incidents.add(incident)
        records.append(doc)
        previous,seen = pin,seq
    if seen != count or previous != head:
        raise EvidenceRejected("incident archive rollback or split history")
    return records


def inspect(path,policy,auditors,head,count):
    try:
        with closing(_connect(path,True)) as con:
            con.execute("BEGIN")
            records = _replay(con,policy,auditors,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("incident archive inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_PROGRESS_QUARANTINE","head":head,"count":count,
            "quarantine":bool(records),"decision":"HOLD","authorization":"DENY"}


def _source(path,source):
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("exact source context required")
    publication._separate(path,source["local"])
    publication._separate(path,source["path"])
    publication._separate(source["path"],source["local"])
    return {k:source[k] for k in POLICY},{k:source[k] for k in PINS}


def append(path,source,auditors,keys,prior_head,prior_count,nonce):
    policy,pins = _source(path,source)
    _,_,_,a,_,context = _policy(policy,auditors)
    bundle._signers(keys,a)
    _anchor(prior_head,prior_count)
    try:
        with closing(_connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con,policy,a,prior_head,prior_count)
            local_blob,external_blob = _snapshot(source["local"]),_snapshot(source["path"])
            evidence,_,_ = _compare(policy,a,pins,local_blob,external_blob)
            body = _body(context,prior_count+1,prior_head,nonce,evidence,local_blob,external_blob,a)
            raw = bundle._signed(body,keys)
            pin = digest(raw)
            con.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?)",
                        (prior_count+1,pin,body["incident_digest"],nonce,raw,local_blob,external_blob))
            _replay(con,policy,a,pin,prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic incident archival denied") from exc
    return {"status":"LOCAL_QUARANTINE_ARCHIVE_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"incident_digest":body["incident_digest"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def assess_recovery(path,source,auditors,head,count):
    """Read-only assessment; matching current evidence cannot clear quarantine."""
    policy,pins = _source(path,source)
    try:
        with closing(_connect(path,True)) as con:
            con.execute("BEGIN")
            records = _replay(con,policy,auditors,head,count)
            if not records:
                raise EvidenceRejected("nonempty pinned incident archive required")
            evidence,registry_heads,receipt_heads = _compare(policy,auditors,pins,
                                    _snapshot(source["local"]),_snapshot(source["path"]))
            if evidence["classification"] != "VERIFIED_MATCHING_PROGRESS_PUBLICATION":
                raise EvidenceRejected("current histories still disagree")
            for old in records:
                if (pins["progress_count"] < max(old["progress_count"],old["receipt_count"])
                        or registry_heads.get(old["count"]) != old["head"]
                        or receipt_heads.get(old["receipt_count"]) != old["receipt_head"]):
                    raise EvidenceRejected("current recovery replaces or rolls back historical anchors")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("recovery assessment unavailable") from exc
    return {"status":"VERIFIED_RECOVERY_CANDIDATE_QUARANTINE_RETAINED","head":head,"count":count,
            "current_progress_head":pins["progress_head"],"current_receipt_head":pins["receipt_head"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
