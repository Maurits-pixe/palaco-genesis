"""v19.8 durable admission conflict testimony and gated reservation.

Independent pins remain mandatory. The gate protects this API, not older
writers or unrelated databases. No fork selection or execution authority.
"""
from __future__ import annotations

from contextlib import closing
from itertools import combinations
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_admission_publication_v197 as publication

admission = publication.admission
bundle = publication.bundle
anchors = publication.anchors
segments = publication.segments
VERSION = "PALACO-BT-CI-ADMISSION-CONFLICT-V1"
MAX_INCIDENTS = 128
MAX_CHAIN = 64*1024*1024
SOURCE_FIELDS = {"path","local","registry_id","governors","trust","publishers",
                 "publication_id","head","count","receipt_head","receipt_count"}
FIELDS = {"version","context_digest","sequence","previous_digest","nonce","incident_digest",
          "local_head","local_count","receipt_head","receipt_count","common_count",
          "classification","local_chain_digest","published_chain_digest","auditor_ids",
          "quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE admission_conflicts (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 incident_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 local_chain BLOB NOT NULL,
 published_chain BLOB NOT NULL
);"""


def _anchor(head,count):
    admission._anchor(head,count)
    if count>MAX_INCIDENTS:
        raise EvidenceRejected("admission incident capacity exceeded")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("admission conflict destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("admission conflict initialization failed") from exc


def _policy(path,source,auditors):
    if type(source) is not dict or set(source)!=SOURCE_FIELDS:
        raise EvidenceRejected("exact admission source context required")
    g,p,context,pc = publication._policy(source["registry_id"],source["governors"],
                          source["trust"],source["publishers"],source["publication_id"])
    a,_ = admission._policy(source["registry_id"],auditors,source["trust"])
    if set(a)&(set(g)|set(p)):
        raise EvidenceRejected("admission incident auditor role overlap")
    for first,second in combinations((path,source["local"],source["path"]),2):
        admission.transport.dossier.master.publication._separate(first,second)
    ic = digest(serialize({"version":VERSION,"publication_context":pc,"auditors":sorted(a)}))
    return g,p,a,context,pc,ic


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","admission_conflicts",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected admission incident schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected admission incident journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("admission conflict store oversized")


def _encode(rows,width):
    """Canonical length-prefixed bytes, bounded before allocation."""
    out = bytearray()
    for seq,row in enumerate(rows,1):
        if seq>admission.MAX_EVENTS or len(row)!=width:
            raise EvidenceRejected("invalid admission proof row")
        for raw in row:
            if type(raw) is not bytes or not 0<len(raw)<=8192:
                raise EvidenceRejected("invalid admission proof document")
            if len(out)+4+len(raw)>MAX_CHAIN:
                raise EvidenceRejected("admission proof chain oversized")
            out.extend(len(raw).to_bytes(4,"big"))
            out.extend(raw)
    return bytes(out)


def _rows(raw,width,count):
    if type(raw) is not bytes or len(raw)>MAX_CHAIN:
        raise EvidenceRejected("invalid admission proof chain size")
    offset = 0
    for _ in range(count):
        row = []
        for _ in range(width):
            if offset+4>len(raw):
                raise EvidenceRejected("truncated admission proof length")
            n = int.from_bytes(raw[offset:offset+4],"big")
            offset += 4
            if not 0<n<=8192 or offset+n>len(raw):
                raise EvidenceRejected("truncated or oversized admission proof document")
            row.append(raw[offset:offset+n])
            offset += n
        yield tuple(row)
    if offset!=len(raw):
        raise EvidenceRejected("unexpected trailing admission proof bytes")


def _history(raw,published,roles,head,count):
    admission._anchor(head,count)
    g,p,_,context,pc,_ = roles
    state = {"active":set(),"revoked":set(),"sessions":{},"transfers":set(),
             "bundles":set(),"segments":{},"indices":{},"receipts":{}}
    event_previous,receipt_previous = ZERO,ZERO
    history = []
    for seq,row in enumerate(_rows(raw,2 if published else 1,count),1):
        event = row[0]
        pin = digest(event)
        doc = anchors._read(event,pin,admission.FIELDS,g)
        anchors._equal(doc,admission._body(context,seq,event_previous,
                                          doc["action"],doc["evidence"],g))
        admission._apply(state,doc["action"],doc["evidence"])
        if published:
            receipt = row[1]
            rp = digest(receipt)
            signed = anchors._read(receipt,rp,publication.FIELDS,p)
            anchors._equal(signed,publication._body(pc,seq,receipt_previous,pin,p))
            receipt_previous = rp
        history.append(pin)
        event_previous = pin
    if (receipt_previous if published else event_previous)!=head:
        raise EvidenceRejected("archived admission tip mismatch")
    return tuple(history)


def _evidence(local,published,roles,head,count,receipt_head,receipt_count):
    actual = _history(local,False,roles,head,count)
    remote = _history(published,True,roles,receipt_head,receipt_count)
    status = publication._classify(actual,remote)
    if status not in ("QUARANTINE_CONFLICTING_ADMISSION_HISTORIES",
                      "QUARANTINE_ADMISSION_PUBLICATION_AHEAD"):
        raise EvidenceRejected("no signed admission conflict to archive")
    common = 0
    for x,y in zip(actual,remote):
        if x!=y:
            break
        common += 1
    return {"local_head":head,"local_count":count,"receipt_head":receipt_head,
            "receipt_count":receipt_count,"common_count":common,"classification":status,
            "local_chain_digest":digest(local),"published_chain_digest":digest(published)}


def _body(roles,seq,previous,nonce,evidence):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_INCIDENTS:
        raise EvidenceRejected("admission conflict capacity exceeded")
    check_hex(nonce)
    a,ic = roles[2],roles[-1]
    incident = digest(serialize({"context":ic,"evidence":evidence}))
    return {"version":VERSION,"context_digest":ic,"sequence":seq,"previous_digest":previous,
            "nonce":nonce,"incident_digest":incident,**evidence,"auditor_ids":sorted(a),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,roles,head,count):
    _anchor(head,count)
    _schema(con)
    previous,seen = ZERO,0
    nonces,incidents = set(),set()
    for seq,(number,pin,incident,nonce,raw,local,published) in enumerate(con.execute(
            "SELECT sequence,record_digest,incident_digest,nonce,payload,local_chain,published_chain "
            "FROM admission_conflicts ORDER BY sequence LIMIT ?",(MAX_INCIDENTS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("admission incident sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,roles[2])
        if (type(local) is not bytes or type(published) is not bytes
                or len(local)>MAX_CHAIN or len(published)>MAX_CHAIN
                or digest(local)!=doc["local_chain_digest"]
                or digest(published)!=doc["published_chain_digest"]):
            raise EvidenceRejected("admission conflict proof replaced")
        evidence = _evidence(local,published,roles,doc["local_head"],doc["local_count"],
                             doc["receipt_head"],doc["receipt_count"])
        anchors._equal(doc,_body(roles,seq,previous,doc["nonce"],evidence))
        if nonce!=doc["nonce"] or incident!=doc["incident_digest"] or nonce in nonces or incident in incidents:
            raise EvidenceRejected("admission incident index or replay mismatch")
        nonces.add(nonce)
        incidents.add(incident)
        previous,seen = pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("admission conflict archive rollback or fork")


def inspect(path,source,auditors,head,count):
    roles = _policy(path,source,auditors)
    try:
        with closing(segments._connect(path,True)) as con:
            con.execute("BEGIN")
            _replay(con,roles,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("admission conflict inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_ADMISSION_CONFLICT_TESTIMONY",
            "head":head,"count":count,"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def append(path,source,auditors,keys,prior_head,prior_count,nonce):
    roles = _policy(path,source,auditors)
    g,p,a,context,pc,_ = roles
    bundle._signers(keys,a)
    args = {k:v for k,v in source.items() if k not in ("receipt_head","receipt_count")}
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con,roles,prior_head,prior_count)
            with publication._sources(**args,write=False) as data:
                ext,src,_,_,_,_,actual,_ = data
                remote,_ = publication._replay(ext,g,p,context,pc,source["receipt_head"],source["receipt_count"])
                local = _encode(src.execute("SELECT payload FROM admission_events ORDER BY sequence"),1)
                published = _encode(ext.execute("SELECT event,receipt FROM admission_publications ORDER BY sequence"),2)
                evidence = _evidence(local,published,roles,source["head"],source["count"],
                                     source["receipt_head"],source["receipt_count"])
                if evidence["classification"]!=publication._classify(actual,remote):
                    raise EvidenceRejected("admission proof differs from source replay")
                body = _body(roles,prior_count+1,prior_head,nonce,evidence)
                raw = bundle._signed(body,keys)
                pin = digest(raw)
                con.execute("INSERT INTO admission_conflicts VALUES (?,?,?,?,?,?,?)",
                            (prior_count+1,pin,body["incident_digest"],nonce,raw,local,published))
                _replay(con,roles,pin,prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic admission conflict archive denied") from exc
    return {"status":"LOCAL_ADMISSION_CONFLICT_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"classification":evidence["classification"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def reserve(path,source,auditors,conflict_head,conflict_count,keys,header,header_pin,args,recipient_key):
    """New guarded route; incident and publication reads held through local commit."""
    roles = _policy(path,source,auditors)
    g,p,_,context,pc,_ = roles
    bundle._signers(keys,g)
    _,arg_context = admission._policy(source["registry_id"],g,args["trust"])
    if arg_context!=context:
        raise EvidenceRejected("reservation trust context mismatch")
    _,_,e = admission._session(header,header_pin,args,recipient_key,None)
    try:
        # Fixed lock order: incident archive, publication, local writer.
        with closing(segments._connect(path,True)) as inc:
            inc.execute("BEGIN")
            _replay(inc,roles,conflict_head,conflict_count)
            if conflict_count:
                raise EvidenceRejected("recorded admission conflict blocks reservation")
            with closing(segments._connect(source["path"],True)) as ext:
                ext.execute("BEGIN")
                remote,_ = publication._replay(ext,g,p,context,pc,source["receipt_head"],source["receipt_count"])
                with closing(segments._connect(source["local"],False)) as src:
                    src.execute("BEGIN IMMEDIATE")
                    state = admission._replay(src,g,context,source["head"],source["count"])
                    actual = tuple(pin for (pin,) in src.execute(
                        "SELECT event_digest FROM admission_events ORDER BY sequence"))
                    if publication._classify(actual,remote)!="VERIFIED_MATCHING_ADMISSION_PUBLICATION":
                        raise EvidenceRejected("complete matching admission publication required")
                    src.execute("INSERT INTO admitted_headers VALUES (?,?)",(header_pin,header))
                    out = admission._commit(src,g,context,keys,source["head"],source["count"],
                                            state,"RESERVE",e)
                ext.execute("COMMIT")
            inc.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("guarded admission reservation denied") from exc
    return {**out,"status":"GUARDED_RESERVATION_REQUIRES_PUBLICATION"}
