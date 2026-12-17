"""v20.5 independent offline tribunal evidence custody.

Each vault entry preserves the original signed source documents in four
bounded SQLite snapshots. One entry per tribunal checkpoint, in order.
Review attestations never authorize recovery or release.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3
import tempfile

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_lineage_tribunal_v204 as tribunal
import witness_publication_archive_receipt_attestation_progress_quarantine_v187 as archive

dual = tribunal.dual
admission = tribunal.admission
segments = tribunal.segments
bundle = tribunal.bundle
anchors = tribunal.anchors
VERSION = "PALACO-BT-CI-TRIBUNAL-EVIDENCE-VAULT-V1"
REVIEW = "PALACO-BT-CI-TRIBUNAL-RECOVERY-ASSESSMENT-V1"
MAX_RECORDS = tribunal.MAX_CHECKPOINTS
LIMITS = (4*1024*1024,4*1024*1024,1024*1024,16*1024*1024)
NAMES = ("witnesses.sqlite","publishers.sqlite","stop.sqlite","tribunal.sqlite")
FIELDS = {"version","context_digest","sequence","previous_digest","tribunal_head",
          "previous_tribunal","witness_head","witness_count","publisher_head","publisher_count",
          "stop_receipt","classification","snapshot_digests","custodian_ids",
          "quarantine","decision","authorization","signatures"}
R_FIELDS = {"version","context_digest","vault_head","vault_count","tribunal_head",
            "classification","proposal_digest","nonce","reviewer_ids","assessment",
            "quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE tribunal_evidence (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 witness_store BLOB NOT NULL,
 publisher_store BLOB NOT NULL,
 stop_store BLOB NOT NULL,
 tribunal_store BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("tribunal vault destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (OSError,sqlite3.Error) as exc:
        raise EvidenceRejected("tribunal vault initialization denied") from exc


def _policy(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id):
    t,tc = tribunal._policy(tribunal_path,source,tribunal_roster,tribunal_id)
    c,_ = tribunal._policy(path,source,custodians,tribunal_id)
    admission.transport.dossier.master.publication._separate(path,tribunal_path)
    if set(c)&set(t):
        raise EvidenceRejected("vault custodians overlap tribunal")
    check_hex(vault_id)
    if vault_id==ZERO:
        raise EvidenceRejected("independent vault identity required")
    context = digest(serialize({"version":VERSION,"tribunal_context":tc,
                                "vault_id":vault_id,"custodians":sorted(c)}))
    return t,tc,c,context


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","tribunal_evidence",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected tribunal vault schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected vault journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("tribunal vault capacity exceeded")


def _anchor(head,count):
    tribunal._anchor(head,count)


def _paths(tribunal_path,source):
    return (source["witness_path"],source["path"],source["policy"]["external"],tribunal_path)


def _capture(tribunal_path,source):
    blobs = []
    for path,limit in zip(_paths(tribunal_path,source),LIMITS):
        if not isinstance(path,Path) or not path.is_file() or path.stat().st_size>limit:
            raise EvidenceRejected("tribunal source snapshot unavailable or oversized")
        raw = archive._snapshot(path)
        if not 0<len(raw)<=limit:
            raise EvidenceRejected("tribunal source snapshot exceeds limit")
        blobs.append(raw)
    return tuple(blobs)


def _snapshot_source(source,tmp,blobs):
    if type(blobs) is not tuple or len(blobs)!=len(NAMES):
        raise EvidenceRejected("exact tribunal evidence stores required")
    for name,raw,limit in zip(NAMES,blobs,LIMITS):
        if type(raw) is not bytes or not 0<len(raw)<=limit:
            raise EvidenceRejected("invalid tribunal snapshot size")
        (tmp/name).write_bytes(raw)
    # No live source database is accessed during archived replay.
    policy = dict(source["policy"],external=tmp/NAMES[2],path=tmp/"incident-unused.sqlite")
    policy["source"] = dict(policy["source"],path=tmp/"publication-unused.sqlite",
                            local=tmp/"runtime-unused.sqlite")
    return dict(source,path=tmp/NAMES[1],witness_path=tmp/NAMES[0],policy=policy)


def _verify_snapshots(source,rosters,tribunal_id,checkpoint,seq,previous_checkpoint,blobs):
    t,tc,c,_ = rosters
    _anchor(checkpoint,seq)
    _anchor(previous_checkpoint,seq-1)
    if seq==0:
        raise EvidenceRejected("nonempty tribunal checkpoint required")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        offline = _snapshot_source(source,tmp,blobs)
        with tribunal._locked(tmp/NAMES[3],offline,t,tribunal_id,checkpoint,seq) as journal:
            con,_,context,last = journal
            if context!=tc or last is None:
                raise EvidenceRejected("archived tribunal context mismatch")
            prior = ZERO if seq==1 else con.execute(
                "SELECT record_digest FROM tribunal_checkpoints WHERE sequence=?",(seq-1,)).fetchone()[0]
            if prior!=previous_checkpoint:
                raise EvidenceRejected("archived tribunal predecessor differs")
            w,p,receipt,classification = last
            offline.update(head=p[-1],count=len(p)-1,witness_head=w[-1],witness_count=len(w)-1)
            with dual._locked(**offline) as data:
                actual_w,actual_p = tribunal._current(data,t)
                historical = dual._ids(data[3][3])|dual._ids(data[5])
                if set(c)&historical:
                    raise EvidenceRejected("custodian overlaps historical source quorum")
                if (actual_w,actual_p)!=(w,p):
                    raise EvidenceRejected("archived source lineage differs from checkpoint")
                with dual._stop_state(offline["policy"],data,receipt):
                    result = {"tribunal_head":checkpoint,"previous_tribunal":prior,
                              "witness_head":w[-1],"witness_count":len(w)-1,
                              "publisher_head":p[-1],"publisher_count":len(p)-1,
                              "stop_receipt":receipt,"classification":classification,
                              "snapshot_digests":{n:digest(b) for n,b in zip(NAMES,blobs)}}
    return result,historical


def _body(context,c,seq,previous,evidence):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_RECORDS:
        raise EvidenceRejected("tribunal vault sequence exceeded")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,**evidence,"custodian_ids":sorted(c),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,source,rosters,tribunal_id,head,count):
    _anchor(head,count)
    _schema(con)
    t,_,c,context = rosters
    previous,checkpoint,seen = ZERO,ZERO,0
    last = None
    all_roles = set(t)|set(c)
    for seq,row in enumerate(con.execute(
            "SELECT sequence,record_digest,payload,witness_store,publisher_store,stop_store,tribunal_store "
            "FROM tribunal_evidence ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)),1):
        number,pin,raw,*snapshots = row
        if seq>count or number!=seq:
            raise EvidenceRejected("tribunal vault sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,c)
        blobs = tuple(snapshots)
        if any(type(b) is not bytes or not 0<len(b)<=limit for b,limit in zip(blobs,LIMITS)):
            raise EvidenceRejected("invalid archived evidence size")
        if doc["snapshot_digests"]!={n:digest(b) for n,b in zip(NAMES,blobs)}:
            raise EvidenceRejected("archived evidence digest mismatch")
        evidence,historical = _verify_snapshots(source,rosters,tribunal_id,doc["tribunal_head"],
                                               seq,checkpoint,blobs)
        anchors._equal(doc,_body(context,c,seq,previous,evidence))
        previous,checkpoint,seen,last = pin,doc["tribunal_head"],seq,doc
        all_roles.update(historical)
    if seen!=count or previous!=head:
        raise EvidenceRejected("tribunal vault rollback or fork")
    return last,all_roles


@contextmanager
def _locked(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
            head,count,write=False):
    rosters = _policy(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id)
    try:
        with closing(segments._connect(path,not write)) as con:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            last,used = _replay(con,source,rosters,tribunal_id,head,count)
            yield con,rosters,last,used
            con.execute("COMMIT")
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("tribunal vault transaction denied") from exc


def append(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
           head,count,checkpoint,keys):
    with _locked(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                 head,count,True) as journal:
        con,rosters,last,_ = journal
        _,_,c,context = rosters
        bundle._signers(keys,c)
        seq = count+1
        prior = last["tribunal_head"] if last else ZERO
        blobs = _capture(tribunal_path,source)
        evidence,_ = _verify_snapshots(source,rosters,tribunal_id,checkpoint,seq,prior,blobs)
        if (evidence["publisher_head"],evidence["publisher_count"],evidence["witness_head"],
                evidence["witness_count"])!=(source["head"],source["count"],
                                             source["witness_head"],source["witness_count"]):
            raise EvidenceRejected("captured checkpoint differs from requested source pins")
        raw = bundle._signed(_body(context,c,seq,head,evidence),keys)
        pin = digest(raw)
        con.execute("INSERT INTO tribunal_evidence VALUES (?,?,?,?,?,?,?)",(seq,pin,raw,*blobs))
        _replay(con,source,rosters,tribunal_id,pin,seq)
    return {"head":pin,"count":seq,"record":raw,"tribunal_head":checkpoint,
            "classification":evidence["classification"],"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def inspect(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,head,count):
    with _locked(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                 head,count) as journal:
        last = journal[2]
    return {"status":"VERIFIED_OFFLINE_TRIBUNAL_EVIDENCE","head":head,"count":count,
            "tribunal_head":last["tribunal_head"] if last else ZERO,
            "classification":last["classification"] if last else "EMPTY",
            "stop_receipt":last["stop_receipt"] if last else ZERO,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _review_body(path,source,tribunal_id,reviewers,used,context,head,count,last,proposal,nonce):
    r,_ = tribunal._policy(path,source,reviewers,tribunal_id)
    if set(r)&used:
        raise EvidenceRejected("recovery reviewers overlap archived signing roles")
    if last is None or not last["classification"].startswith("QUARANTINE_"):
        raise EvidenceRejected("archived quarantine required for recovery assessment")
    if type(proposal) is not bytes or not 0<len(proposal)<=65536:
        raise EvidenceRejected("bounded recovery proposal required")
    check_hex(nonce)
    if nonce==ZERO:
        raise EvidenceRejected("nonzero assessment nonce required")
    body = {"version":REVIEW,"context_digest":context,"vault_head":head,"vault_count":count,
            "tribunal_head":last["tribunal_head"],"classification":last["classification"],
            "proposal_digest":digest(proposal),"nonce":nonce,"reviewer_ids":sorted(r),
            "assessment":"EVIDENCE_VERIFIED_PROPOSAL_NOT_AUTHORIZED","quarantine":True,
            "decision":"HOLD","authorization":"DENY"}
    return r,body


def attest_recovery(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                    head,count,reviewers,keys,proposal,nonce):
    """Sign an evidence-only assessment; proposal semantics are not approved."""
    with _locked(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                 head,count) as journal:
        _,rosters,last,used = journal
        r,body = _review_body(path,source,tribunal_id,reviewers,used,rosters[-1],
                              head,count,last,proposal,nonce)
        bundle._signers(keys,r)
        raw = bundle._signed(body,keys)
    return {"assessment":raw,"assessment_pin":digest(raw),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def verify_assessment(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                      head,count,reviewers,proposal,nonce,assessment,assessment_pin):
    with _locked(path,tribunal_path,source,tribunal_roster,tribunal_id,custodians,vault_id,
                 head,count) as journal:
        _,rosters,last,used = journal
        r,body = _review_body(path,source,tribunal_id,reviewers,used,rosters[-1],
                              head,count,last,proposal,nonce)
        doc = anchors._read(assessment,assessment_pin,R_FIELDS,r)
        anchors._equal(doc,body)
    return {"status":"VERIFIED_EVIDENCE_ONLY_RECOVERY_ASSESSMENT","assessment_pin":assessment_pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
