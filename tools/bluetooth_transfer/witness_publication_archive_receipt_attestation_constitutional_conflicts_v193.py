"""v19.3 durable constitutional split-view evidence.

Original signed chains, independently pinned tips and two incident witnesses.
Archive replay verifies testimony, not missing underlying source snapshots.
Never selects a winning fork or authorizes execution.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import json
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_publication_v192 as publication

ledger = publication.ledger
master = publication.master
archive = publication.archive
anchors = publication.anchors
bundle = publication.bundle
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-CONFLICT-V1"
MAX_RECORDS = 128
MAX_CHAIN = 64*1024*1024
FIELDS = {"version","context_digest","sequence","previous_digest","nonce",
          "incident_digest","local_head","local_count","receipt_head","receipt_count",
          "local_chain_digest","published_chain_digest","common_count","classification",
          "auditor_ids","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE constitutional_conflicts (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 incident_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 local_chain BLOB NOT NULL,
 published_chain BLOB NOT NULL
);"""
SOURCE_FIELDS = {"path","local","state","council","witnesses","publishers",
                 "publication_id","head","count","receipt_head","receipt_count"}


def _anchor(head,count):
    ledger._anchor(head,count)
    if count > MAX_RECORDS:
        raise EvidenceRejected("constitutional incident capacity exceeded")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("constitutional incident destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _policy(path,source,auditors):
    if type(source) is not dict or set(source) != SOURCE_FIELDS:
        raise EvidenceRejected("exact constitutional publication source required")
    state = source["state"]
    c,f,context,fc = ledger._policy(source["local"],state,source["council"],source["witnesses"])
    p = bundle._roster(source["publishers"])
    a = bundle._roster(auditors)
    master._policy(state,p)
    master._policy(state,a)
    if set(p)&(set(c)|set(f)) or set(a)&(set(c)|set(f)|set(p)):
        raise EvidenceRejected("constitutional incident role overlap")
    check_hex(source["publication_id"])
    paths = master._policy(state,c)[0]
    for other in (*paths,source["local"],source["path"]):
        master.publication._separate(path,other)
    pc = digest(serialize({"version":publication.VERSION,"finality_context":fc,
        "publication_id":source["publication_id"],"publishers":sorted(p)}))
    ic = digest(serialize({"version":VERSION,"publication_context":pc,"auditors":sorted(a)}))
    return c,f,p,a,context,fc,pc,ic


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table","constitutional_conflicts",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected constitutional incident schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected incident journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > archive.MAX_DB):
        raise EvidenceRejected("constitutional conflict archive oversized")


def _encode(rows):
    result = []
    size = 0
    for row in rows:
        if len(result) >= ledger.MAX_RECORDS or any(type(x) is not bytes or not 0<len(x)<=8192 for x in row):
            raise EvidenceRejected("invalid signed chain row")
        size += sum(2*len(x)+4 for x in row)+2
        if size > MAX_CHAIN:
            raise EvidenceRejected("signed chain capacity exceeded")
        result.append([x.hex() for x in row])
    raw = serialize(result)
    if len(raw)>MAX_CHAIN:
        raise EvidenceRejected("signed chain capacity exceeded")
    return raw


def _decode(raw,width):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_CHAIN:
        raise EvidenceRejected("invalid archived chain size")
    try:
        rows = json.loads(raw.decode("utf-8"))
        if type(rows) is not list or len(rows)>ledger.MAX_RECORDS:
            raise EvidenceRejected("invalid archived chain count")
        result = []
        for row in rows:
            if type(row) is not list or len(row)!=width or any(type(x) is not str or not 0<len(x)<=16384 for x in row):
                raise EvidenceRejected("invalid archived chain row")
            result.append(tuple(bytes.fromhex(x) for x in row))
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise EvidenceRejected("invalid archived chain encoding") from exc
    if _encode(result)!=raw:
        raise EvidenceRejected("noncanonical archived chain")
    return result


def _local_history(raw,c,f,context,fc,head,count):
    ledger._anchor(head,count)
    rows = _decode(raw,2)
    if len(rows)!=count:
        raise EvidenceRejected("local finality chain count mismatch")
    cp,fp,prior = ZERO,ZERO,None
    history = []
    for seq,(checkpoint,finality) in enumerate(rows,1):
        next_cp,next_fp = digest(checkpoint),digest(finality)
        doc = master._read(checkpoint,next_cp,c,context)
        if doc["sequence"]!=seq or doc["previous_digest"]!=cp:
            raise EvidenceRejected("archived checkpoint predecessor mismatch")
        if prior is not None and (any(doc[n]<prior[n] for _,n in master.PAIRS)
                or all(doc[k]==prior[k] for k in master.PIN_FIELDS)
                or any(doc[n]==prior[n] and doc[h]!=prior[h] for h,n in master.PAIRS)):
            raise EvidenceRejected("archived source anchors rolled back")
        final = anchors._read(finality,next_fp,ledger.FIELDS,f)
        anchors._equal(final,ledger._body(fc,seq,fp,next_cp,cp,f))
        history.append(next_fp)
        cp,fp,prior = next_cp,next_fp,doc
    if fp!=head:
        raise EvidenceRejected("archived local finality pin mismatch")
    return tuple(history)


def _published_history(raw,c,f,p,context,fc,pc,head,count):
    ledger._anchor(head,count)
    rows = _decode(raw,3)
    if len(rows)!=count:
        raise EvidenceRejected("archived publication count mismatch")
    with closing(sqlite3.connect(":memory:",isolation_level=None)) as con:
        # v19.2 expects DELETE journal, which in-memory SQLite cannot provide.
        # Replay the same signed local chain first, then verify every receipt.
        local = _encode((cp,finality) for cp,finality,_ in rows)
        tip = ZERO if not rows else digest(rows[-1][1])
        history = _local_history(local,c,f,context,fc,tip,count)
        previous = ZERO
        for seq,(cp,finality,receipt) in enumerate(rows,1):
            pin = digest(receipt)
            doc = anchors._read(receipt,pin,publication.FIELDS,p)
            anchors._equal(doc,publication._body(pc,seq,previous,digest(finality),digest(cp),p))
            previous = pin
        if previous!=head:
            raise EvidenceRejected("archived publication pin mismatch")
    return history


def _evidence(local,published,c,f,p,context,fc,pc,head,count,receipt_head,receipt_count):
    actual = _local_history(local,c,f,context,fc,head,count)
    external = _published_history(published,c,f,p,context,fc,pc,receipt_head,receipt_count)
    common = 0
    for x,y in zip(actual,external):
        if x!=y:
            break
        common += 1
    if common<min(len(actual),len(external)):
        status = "QUARANTINE_CONFLICTING_FINALITY_PUBLICATIONS"
    elif len(external)>len(actual):
        status = "QUARANTINE_FINALITY_PUBLICATION_AHEAD"
    else:
        raise EvidenceRejected("no archived constitutional split or publication-ahead evidence")
    return {"local_head":head,"local_count":count,"receipt_head":receipt_head,
            "receipt_count":receipt_count,"common_count":common,"classification":status,
            "local_chain_digest":digest(local),"published_chain_digest":digest(published)}


def _body(ic,seq,previous,nonce,evidence,a):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_RECORDS:
        raise EvidenceRejected("incident capacity exceeded")
    check_hex(nonce)
    incident = digest(serialize({"context":ic,"evidence":evidence}))
    return {"version":VERSION,"context_digest":ic,"sequence":seq,"previous_digest":previous,
            "nonce":nonce,"incident_digest":incident,**evidence,"auditor_ids":sorted(a),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,roles,head,count):
    _anchor(head,count)
    _schema(con)
    c,f,p,a,context,fc,pc,ic = roles
    previous,seen = ZERO,0
    nonces,incidents = set(),set()
    for seq,(number,pin,incident,nonce,raw,local,published) in enumerate(con.execute(
            "SELECT sequence,record_digest,incident_digest,nonce,payload,local_chain,published_chain "
            "FROM constitutional_conflicts ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq>count or number!=seq:
            raise EvidenceRejected("constitutional incident sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,a)
        evidence = _evidence(local,published,c,f,p,context,fc,pc,doc["local_head"],
                             doc["local_count"],doc["receipt_head"],doc["receipt_count"])
        anchors._equal(doc,_body(ic,seq,previous,doc["nonce"],evidence,a))
        if incident!=doc["incident_digest"] or nonce!=doc["nonce"] or nonce in nonces or incident in incidents:
            raise EvidenceRejected("constitutional incident index or replay mismatch")
        nonces.add(nonce)
        incidents.add(incident)
        previous,seen = pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("constitutional incident archive rollback")


def inspect(path,source,auditors,head,count):
    roles = _policy(path,source,auditors)
    try:
        with closing(archive._connect(path,True)) as con:
            con.execute("BEGIN")
            _replay(con,roles,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("constitutional incident inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_CONSTITUTIONAL_INCIDENT_TESTIMONY",
            "head":head,"count":count,"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def append(path,source,auditors,keys,prior_head,prior_count,nonce):
    roles = _policy(path,source,auditors)
    c,f,p,a,context,fc,pc,ic = roles
    bundle._signers(keys,a)
    args = {k:v for k,v in source.items() if k not in ("receipt_head","receipt_count")}
    try:
        with closing(archive._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con,roles,prior_head,prior_count)
            with publication._sources(**args,write=False) as data:
                ext,src,_,_,_,_,_,_,actual,coverage = data
                external = publication._replay(ext,c,f,p,context,fc,pc,
                                               source["receipt_head"],source["receipt_count"])
                # New auditors independently check all available underlying histories.
                master._snapshot(source["state"],a)
                local = _encode(src.execute("SELECT checkpoint,finality FROM constitutional_finality ORDER BY sequence"))
                published = _encode(ext.execute("SELECT checkpoint,finality,receipt FROM finality_publications ORDER BY sequence"))
                evidence = _evidence(local,published,c,f,p,context,fc,pc,source["head"],source["count"],
                                     source["receipt_head"],source["receipt_count"])
                if publication._classify(actual,external,coverage)!=evidence["classification"]:
                    raise EvidenceRejected("archived conflict differs from source reconciliation")
                body = _body(ic,prior_count+1,prior_head,nonce,evidence,a)
                raw = bundle._signed(body,keys)
                pin = digest(raw)
                con.execute("INSERT INTO constitutional_conflicts VALUES (?,?,?,?,?,?,?)",
                            (prior_count+1,pin,body["incident_digest"],nonce,raw,local,published))
                _replay(con,roles,pin,prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic constitutional incident registration denied") from exc
    return {"status":"LOCAL_CONSTITUTIONAL_INCIDENT_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"classification":evidence["classification"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
