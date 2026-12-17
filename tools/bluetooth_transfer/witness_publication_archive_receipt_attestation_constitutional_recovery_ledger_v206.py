"""v20.6 durable evidence-only recovery assessments and publication.

One immutable quarantined vault tip, fixed separate reviewer/publisher
rosters, one proposal digest and nonce per ledger. No recovery authority.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_tribunal_vault_v205 as vault

tribunal = vault.tribunal
admission = vault.admission
segments = vault.segments
bundle = vault.bundle
anchors = vault.anchors
VERSION = "PALACO-BT-CI-TRIBUNAL-RECOVERY-LEDGER-V1"
PUBLICATION = "PALACO-BT-CI-TRIBUNAL-RECOVERY-PUBLICATION-V1"
MAX_RECORDS = 256
MAX_DB = 32*1024*1024
FIELDS = {"version","context_digest","sequence","previous_digest","assessment_digest",
          "proposal_digest","nonce","reviewer_ids","quarantine","decision","authorization","signatures"}
P_FIELDS = {"version","context_digest","sequence","previous_receipt","record_digest",
            "publisher_ids","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE recovery_assessments (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 proposal_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL,
 assessment BLOB NOT NULL,
 proposal BLOB NOT NULL
);"""
P_SCHEMA = """CREATE TABLE recovery_publications (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 record_digest TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL,
 assessment BLOB NOT NULL,
 proposal BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""
EVIDENCE_FIELDS = {"path","tribunal_path","source","tribunal_roster","tribunal_id",
                   "custodians","vault_id","head","count"}


def _initialize(path,schema):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("recovery destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(schema)
    except (OSError,sqlite3.Error) as exc:
        raise EvidenceRejected("recovery initialization denied") from exc


def initialize(path):
    _initialize(path,SCHEMA)


def initialize_publication(path):
    _initialize(path,P_SCHEMA)


def _anchor(head,count):
    admission._anchor(head,count)
    if count>MAX_RECORDS:
        raise EvidenceRejected("recovery record capacity exceeded")


def _schema(con,published=False):
    name,sql = ("recovery_publications",P_SCHEMA) if published else ("recovery_assessments",SCHEMA)
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table",name,sql.rstrip(";"))]:
        raise EvidenceRejected("unexpected recovery schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected recovery journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>MAX_DB):
        raise EvidenceRejected("recovery database capacity exceeded")


def _separate(path,evidence):
    source = evidence["source"]
    policy = source["policy"]
    for other in (evidence["path"],evidence["tribunal_path"],source["path"],
                  source["witness_path"],policy["external"],policy["path"],
                  policy["source"]["path"],policy["source"]["local"]):
        admission.transport.dossier.master.publication._separate(path,other)


@contextmanager
def _evidence(path,evidence,reviewers,ledger_id):
    if type(evidence) is not dict or set(evidence)!=EVIDENCE_FIELDS:
        raise EvidenceRejected("exact independently trusted vault context required")
    _separate(path,evidence)
    check_hex(ledger_id)
    if ledger_id==ZERO:
        raise EvidenceRejected("nonzero recovery ledger identity required")
    with vault._locked(**evidence) as data:
        _,rosters,last,used = data
        r,_ = tribunal._policy(path,evidence["source"],reviewers,evidence["tribunal_id"])
        if set(r)&used:
            raise EvidenceRejected("recovery reviewer role overlap")
        if last is None or not last["classification"].startswith("QUARANTINE_"):
            raise EvidenceRejected("verified archived quarantine required")
        context = digest(serialize({"version":VERSION,"vault_context":rosters[-1],
            "vault_head":evidence["head"],"vault_count":evidence["count"],
            "ledger_id":ledger_id,"reviewers":sorted(r)}))
        yield evidence,r,context,rosters[-1],last,used


def _assessment(path,data,proposal,nonce):
    evidence,r,_,vc,last,used = data
    return vault._review_body(path,evidence["source"],evidence["tribunal_id"],r,used,vc,
                              evidence["head"],evidence["count"],last,proposal,nonce)


def _body(context,r,seq,previous,assessment,proposal,nonce):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_RECORDS:
        raise EvidenceRejected("recovery sequence capacity exceeded")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"assessment_digest":digest(assessment),
            "proposal_digest":digest(proposal),"nonce":nonce,"reviewer_ids":sorted(r),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _verify_record(path,data,seq,previous,record,pin,assessment,proposal):
    _,r,context,_,_,_ = data
    if type(proposal) is not bytes or not 0<len(proposal)<=65536:
        raise EvidenceRejected("invalid stored recovery proposal")
    doc = anchors._read(record,pin,FIELDS,r)
    nonce = doc["nonce"]
    _,expected = _assessment(path,data,proposal,nonce)
    signed = anchors._read(assessment,doc["assessment_digest"],vault.R_FIELDS,r)
    anchors._equal(signed,expected)
    anchors._equal(doc,_body(context,r,seq,previous,assessment,proposal,nonce))
    return doc


def _replay(con,path,data,head,count):
    _anchor(head,count)
    _schema(con)
    previous,seen = ZERO,0
    history,proposals,nonces = [],set(),set()
    for seq,(number,pin,pd,nonce,record,assessment,proposal) in enumerate(con.execute(
            "SELECT sequence,record_digest,proposal_digest,nonce,record,assessment,proposal "
            "FROM recovery_assessments ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("recovery sequence mismatch")
        doc = _verify_record(path,data,seq,previous,record,pin,assessment,proposal)
        if pd!=doc["proposal_digest"] or nonce!=doc["nonce"] or pd in proposals or nonce in nonces:
            raise EvidenceRejected("recovery proposal or nonce replay")
        proposals.add(pd)
        nonces.add(nonce)
        history.append(pin)
        previous,seen = pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("recovery ledger rollback or fork")
    return tuple(history)


@contextmanager
def _locked(path,evidence,reviewers,ledger_id,head,count,write=False):
    try:
        with closing(segments._connect(path,not write)) as con:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with _evidence(path,evidence,reviewers,ledger_id) as data:
                history = _replay(con,path,data,head,count)
                yield con,data,history
                con.execute("COMMIT")
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("recovery ledger transaction denied") from exc


def append(path,evidence,reviewers,ledger_id,head,count,keys,proposal,nonce):
    with _locked(path,evidence,reviewers,ledger_id,head,count,True) as journal:
        con,data,_ = journal
        r,body = _assessment(path,data,proposal,nonce)
        bundle._signers(keys,r)
        assessment = bundle._signed(body,keys)
        record = bundle._signed(_body(data[2],r,count+1,head,assessment,proposal,nonce),keys)
        pin = digest(record)
        con.execute("INSERT INTO recovery_assessments VALUES (?,?,?,?,?,?,?)",
                    (count+1,pin,digest(proposal),nonce,record,assessment,proposal))
        _replay(con,path,data,pin,count+1)
    return {"head":pin,"count":count+1,"record":record,"assessment":assessment,
            "assessment_pin":digest(assessment),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def inspect(path,evidence,reviewers,ledger_id,head,count):
    with _locked(path,evidence,reviewers,ledger_id,head,count):
        pass
    return {"status":"VERIFIED_RECOVERY_ASSESSMENT_LEDGER","head":head,"count":count,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _publisher(path,data,publishers,publication_id):
    evidence,r,context,_,_,used = data
    p,_ = tribunal._policy(path,evidence["source"],publishers,evidence["tribunal_id"])
    if set(p)&(used|set(r)):
        raise EvidenceRejected("recovery publisher role overlap")
    check_hex(publication_id)
    if publication_id==ZERO:
        raise EvidenceRejected("nonzero recovery publication identity required")
    pc = digest(serialize({"version":PUBLICATION,"ledger_context":context,
                           "publication_id":publication_id,"publishers":sorted(p)}))
    return p,pc


def _receipt(pc,p,seq,previous,record_pin):
    _anchor(previous,seq-1)
    check_hex(record_pin)
    if not 1<=seq<=MAX_RECORDS:
        raise EvidenceRejected("recovery publication capacity exceeded")
    return {"version":PUBLICATION,"context_digest":pc,"sequence":seq,
            "previous_receipt":previous,"record_digest":record_pin,"publisher_ids":sorted(p),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _published(con,path,data,p,pc,head,count):
    _anchor(head,count)
    _schema(con,True)
    previous,prior_record,seen = ZERO,ZERO,0
    history,proposals,nonces = [],set(),set()
    for seq,(number,pin,rp,record,assessment,proposal,receipt) in enumerate(con.execute(
            "SELECT sequence,receipt_digest,record_digest,record,assessment,proposal,receipt "
            "FROM recovery_publications ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("recovery publication sequence mismatch")
        doc = _verify_record(path,data,seq,prior_record,record,rp,assessment,proposal)
        if doc["proposal_digest"] in proposals or doc["nonce"] in nonces:
            raise EvidenceRejected("published recovery proposal or nonce replay")
        proposals.add(doc["proposal_digest"])
        nonces.add(doc["nonce"])
        signed = anchors._read(receipt,pin,P_FIELDS,p)
        anchors._equal(signed,_receipt(pc,p,seq,previous,rp))
        history.append(rp)
        previous,prior_record,seen = pin,rp,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("recovery publication rollback or fork")
    return tuple(history)


@contextmanager
def _publication(external,path,evidence,reviewers,ledger_id,head,count,publishers,
                 publication_id,receipt_head,receipt_count,write=False):
    if type(evidence) is not dict or set(evidence)!=EVIDENCE_FIELDS:
        raise EvidenceRejected("exact vault context required")
    _separate(external,evidence)
    admission.transport.dossier.master.publication._separate(external,path)
    try:
        with closing(segments._connect(external,not write)) as ext:
            ext.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with _locked(path,evidence,reviewers,ledger_id,head,count) as journal:
                con,data,actual = journal
                p,pc = _publisher(external,data,publishers,publication_id)
                remote = _published(ext,path,data,p,pc,receipt_head,receipt_count)
                yield ext,con,data,actual,remote,p,pc
                ext.execute("COMMIT")
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("recovery publication transaction denied") from exc


def _classify(actual,remote):
    n = min(len(actual),len(remote))
    if actual[:n]!=remote[:n]:
        return "QUARANTINE_RECOVERY_HISTORY_FORK"
    if len(remote)>len(actual):
        return "QUARANTINE_RECOVERY_PUBLICATION_AHEAD"
    if len(remote)<len(actual):
        return "RECOVERY_AWAITS_PUBLICATION"
    return "VERIFIED_MATCHING_RECOVERY_PUBLICATION"


def reconcile(external,path,evidence,reviewers,ledger_id,head,count,publishers,
              publication_id,receipt_head,receipt_count):
    with _publication(external,path,evidence,reviewers,ledger_id,head,count,publishers,
                      publication_id,receipt_head,receipt_count) as journal:
        status = _classify(journal[3],journal[4])
    return {"status":status,"local_count":count,"published_count":receipt_count,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def publish(external,path,evidence,reviewers,ledger_id,head,count,publishers,
            publication_id,receipt_head,receipt_count,keys):
    with _publication(external,path,evidence,reviewers,ledger_id,head,count,publishers,
                      publication_id,receipt_head,receipt_count,True) as journal:
        ext,con,data,actual,remote,p,pc = journal
        bundle._signers(keys,p)
        if _classify(actual,remote)!="RECOVERY_AWAITS_PUBLICATION":
            raise EvidenceRejected("compatible unpublished assessment required")
        seq = receipt_count+1
        rp,record,assessment,proposal = con.execute(
            "SELECT record_digest,record,assessment,proposal FROM recovery_assessments WHERE sequence=?",
            (seq,)).fetchone()
        receipt = bundle._signed(_receipt(pc,p,seq,receipt_head,rp),keys)
        pin = digest(receipt)
        ext.execute("INSERT INTO recovery_publications VALUES (?,?,?,?,?,?,?)",
                    (seq,pin,rp,record,assessment,proposal,receipt))
        if _published(ext,path,data,p,pc,pin,seq)!=actual[:seq]:
            raise EvidenceRejected("recovery publication prefix mismatch")
    return {"receipt":receipt,"receipt_head":pin,"receipt_count":seq,"record_digest":rp,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect_publication(external,evidence,reviewers,ledger_id,publishers,publication_id,
                        receipt_head,receipt_count):
    """Replay published assessments against archived vault without local ledger."""
    try:
        with closing(segments._connect(external,True)) as ext:
            ext.execute("BEGIN")
            with _evidence(external,evidence,reviewers,ledger_id) as data:
                p,pc = _publisher(external,data,publishers,publication_id)
                history = _published(ext,external,data,p,pc,receipt_head,receipt_count)
                ext.execute("COMMIT")
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("independent recovery publication unavailable") from exc
    return {"status":"VERIFIED_PUBLISHED_RECOVERY_EVIDENCE","receipt_head":receipt_head,
            "receipt_count":receipt_count,"record_head":history[-1] if history else ZERO,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
