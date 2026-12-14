"""v20.1 independent emergency stop publication and guarded dispatch.

A pinned external stop receipt blocks the new guarded route even if the
local store is restored. Fixed trusted rosters, no automatic unfreeze.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_safety_v200 as safety

runtime = safety.runtime
admission = safety.admission
segments = safety.segments
bundle = safety.bundle
anchors = safety.anchors
VERSION = "PALACO-BT-CI-EMERGENCY-STOP-PUBLICATION-V1"
FIELDS = {"version","context_digest","migration_digest","stop_digest",
          "event_head","event_count","runtime_head","publisher_ids",
          "quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE stop_publication (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 stop BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("stop publication destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("stop publication initialization denied") from exc


def _policy(external,path,source,auditors,witnesses,publishers,publication_id):
    policy = safety._policy(path,source,auditors,witnesses)
    roles,e,sc = policy
    p,_ = admission._policy(source["registry_id"],publishers,source["trust"])
    if set(p)&(set(e)|set(roles[0])|set(roles[1])|set(roles[2])):
        raise EvidenceRejected("stop publisher role overlap")
    for other in (path,source["path"],source["local"]):
        admission.transport.dossier.master.publication._separate(external,other)
    check_hex(publication_id)
    pc = digest(serialize({"version":VERSION,"stop_context":sc,
                           "publication_id":publication_id,"publishers":sorted(p)}))
    return policy,p,pc


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","stop_publication",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected stop publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected stop publication journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>1024*1024):
        raise EvidenceRejected("stop publication store oversized")


def _stop(raw,stop_pin,policy,migration_pin):
    _,e,sc = policy
    doc = anchors._read(raw,stop_pin,safety.FIELDS,e)
    anchors._equal(doc,safety._body(sc,e,doc["event_head"],doc["event_count"],
                                   migration_pin,doc["runtime_head"],doc["reason_digest"]))
    return doc


def _body(pc,p,stop_pin,doc):
    return {"version":VERSION,"context_digest":pc,"migration_digest":doc["migration_digest"],
            "stop_digest":stop_pin,"event_head":doc["event_head"],"event_count":doc["event_count"],
            "runtime_head":doc["runtime_head"],"publisher_ids":sorted(p),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _replay(con,policy,p,pc,migration_pin,receipt_pin):
    check_hex(receipt_pin)
    check_hex(migration_pin)
    if migration_pin==ZERO:
        raise EvidenceRejected("independent migration pin required")
    _schema(con)
    rows = con.execute("SELECT singleton,stop,receipt FROM stop_publication LIMIT 2").fetchall()
    if not rows and receipt_pin==ZERO:
        return None
    if len(rows)!=1 or rows[0][0]!=1 or receipt_pin==ZERO:
        raise EvidenceRejected("stop publication rollback or unexpected receipt")
    _,raw,receipt = rows[0]
    if type(raw) is not bytes or not 0<len(raw)<=8192:
        raise EvidenceRejected("invalid stop publication document")
    sp = digest(raw)
    doc = _stop(raw,sp,policy,migration_pin)
    signed = anchors._read(receipt,receipt_pin,FIELDS,p)
    anchors._equal(signed,_body(pc,p,sp,doc))
    return {"stop_pin":sp,"stop":raw,"receipt":receipt,"receipt_pin":receipt_pin,
            "event_head":doc["event_head"],"event_count":doc["event_count"],
            "runtime_head":doc["runtime_head"]}


@contextmanager
def _locked(external,path,source,auditors,witnesses,publishers,publication_id,write):
    policy,p,pc = _policy(external,path,source,auditors,witnesses,publishers,publication_id)
    try:
        with closing(segments._connect(external,not write)) as con:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield con,policy,p,pc
            if con.in_transaction:
                con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("stop publication transaction unavailable") from exc


def publish(external,path,source,auditors,witnesses,publishers,publication_id,
            migration_pin,runtime_head,stop_pin,keys):
    if stop_pin==ZERO:
        raise EvidenceRejected("signed local stop required")
    with _locked(external,path,source,auditors,witnesses,publishers,publication_id,True) as data:
        con,policy,p,pc = data
        bundle._signers(keys,p)
        _replay(con,policy,p,pc,migration_pin,ZERO)
        with closing(segments._connect(source["local"],True)) as local:
            local.execute("BEGIN")
            safety._read(local,policy,source["head"],source["count"],migration_pin,runtime_head,stop_pin)
            raw = local.execute("SELECT payload FROM emergency_stop WHERE singleton=1").fetchone()[0]
            doc = _stop(raw,stop_pin,policy,migration_pin)
            receipt = bundle._signed(_body(pc,p,stop_pin,doc),keys)
            pin = digest(receipt)
            con.execute("INSERT INTO stop_publication VALUES (1,?,?)",(raw,receipt))
            result = _replay(con,policy,p,pc,migration_pin,pin)
            # External commit while the exact stopped source remains locked.
            con.execute("COMMIT")
            local.execute("COMMIT")
    return {**result,"status":"LOCAL_STOP_PUBLICATION_REQUIRES_INDEPENDENT_PIN",
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect_publication(external,path,source,auditors,witnesses,publishers,publication_id,
                        migration_pin,receipt_pin):
    with _locked(external,path,source,auditors,witnesses,publishers,publication_id,False) as data:
        con,policy,p,pc = data
        result = _replay(con,policy,p,pc,migration_pin,receipt_pin)
    return {**(result or {}),"status":"VERIFIED_PUBLISHED_STOP_TESTIMONY" if result else
            "VERIFIED_EMPTY_STOP_PUBLICATION","stopped":result is not None,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def reconcile(external,path,source,auditors,witnesses,publishers,publication_id,
              migration_pin,receipt_pin,runtime_head,stop_pin):
    with _locked(external,path,source,auditors,witnesses,publishers,publication_id,False) as data:
        con,policy,p,pc = data
        result = _replay(con,policy,p,pc,migration_pin,receipt_pin)
        if result is not None and (result["stop_pin"]!=stop_pin
                or result["event_head"]!=source["head"] or result["event_count"]!=source["count"]
                or result["runtime_head"]!=runtime_head):
            status = "QUARANTINE_PUBLISHED_STOP_LOCAL_ANCHOR_CONFLICT"
        else:
            try:
                with closing(segments._connect(source["local"],True)) as local:
                    local.execute("BEGIN")
                    safety._read(local,policy,source["head"],source["count"],
                                 migration_pin,runtime_head,stop_pin)
                    local.execute("COMMIT")
                status = ("VERIFIED_MATCHING_STOP" if result else
                          "LOCAL_STOP_AWAITS_PUBLICATION" if stop_pin!=ZERO else
                          "VERIFIED_NO_STOP_AT_PINNED_STATE")
            except (EvidenceRejected,sqlite3.Error,OSError):
                status = "QUARANTINE_LOCAL_STOP_STATE_UNVERIFIED"
    return {"status":status,"published_stop":result is not None,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_receipt(external,path,source,auditors,witnesses,publishers,publication_id,
                    migration_pin,expected_stop_pin):
    check_hex(expected_stop_pin)
    if expected_stop_pin==ZERO:
        raise EvidenceRejected("expected committed stop required")
    with _locked(external,path,source,auditors,witnesses,publishers,publication_id,False) as data:
        con,policy,p,pc = data
        _schema(con)
        row = con.execute("SELECT receipt FROM stop_publication WHERE singleton=1").fetchone()
        if row is None or type(row[0]) is not bytes or not 0<len(row[0])<=8192:
            raise EvidenceRejected("stop receipt unavailable")
        result = _replay(con,policy,p,pc,migration_pin,digest(row[0]))
        if result["stop_pin"]!=expected_stop_pin:
            raise EvidenceRejected("stop receipt differs from independent expectation")
    return {**result,"status":"RECOVERED_STOP_RECEIPT_REQUIRES_INDEPENDENT_PIN",
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def dispatch(external,path,source,auditors,witnesses,publishers,publication_id,
             migration_pin,receipt_pin,runtime_head,conflict_head,conflict_count,
             operation,parameters):
    """Only these guarded entry points consult independent stop custody."""
    operations = {"ADMIT":(runtime.recipient_event,{"keys","recipient"}),
                  "REVOKE":(runtime.recipient_event,{"keys","recipient"}),
                  "RESERVE":(runtime.reserve,{"keys","header","header_pin","args","recipient_key"}),
                  "SEGMENT":(runtime.accept,{"keys","header","header_pin","args","recipient_key","index","ciphertext"}),
                  "COMPLETE":(runtime.finalize,{"keys","header","header_pin","args","recipient_key",
                                                 "recipient_keys","receipt_nonce"}),
                  "PUBLISH":(runtime.publish,{"keys"})}
    if type(operation) is not str or operation not in operations:
        raise EvidenceRejected("unknown guarded operation")
    fn,fields = operations[operation]
    if type(parameters) is not dict or set(parameters)!=fields:
        raise EvidenceRejected("exact guarded operation parameters required")
    kwargs = dict(parameters)
    if operation in ("ADMIT","REVOKE"):
        kwargs["action"] = operation
    with _locked(external,path,source,auditors,witnesses,publishers,publication_id,False) as data:
        con,policy,p,pc = data
        if _replay(con,policy,p,pc,migration_pin,receipt_pin) is not None:
            raise EvidenceRejected("published emergency stop blocks guarded runtime")
        # External stop read remains held through the nested local operation.
        return fn(path=path,source=source,auditors=auditors,conflict_head=conflict_head,
                  conflict_count=conflict_count,migration_pin=migration_pin,
                  runtime_head=runtime_head,**kwargs)
