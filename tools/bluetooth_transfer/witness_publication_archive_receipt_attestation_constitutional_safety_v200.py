"""v20.0 permanent local emergency freeze and pinned read-only recovery.

Emergency witnesses can stop a verified migrated store without reaching
publication or incident services. This is a whole-store stop, not global
recipient revocation. No unfreeze API, authority or production release.
"""
from __future__ import annotations

from contextlib import closing
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_runtime_v199 as runtime

gate = runtime.gate
publication = runtime.publication
admission = runtime.admission
transport = runtime.transport
segments = runtime.segments
bundle = runtime.bundle
anchors = runtime.anchors
VERSION = "PALACO-BT-CI-EMERGENCY-STOP-V1"
FIELDS = {"version","context_digest","migration_digest","runtime_head","event_head",
          "event_count","reason_digest","witness_ids","quarantine","decision",
          "authorization","signatures"}
STOP_SCHEMA = """CREATE TABLE emergency_stop (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 payload BLOB NOT NULL
);"""


def _policy(path,source,auditors,witnesses):
    roles = gate._policy(path,source,auditors)
    e,_ = admission._policy(source["registry_id"],witnesses,source["trust"])
    if set(e)&(set(roles[0])|set(roles[1])|set(roles[2])):
        raise EvidenceRejected("emergency witnesses overlap existing governance roles")
    context = digest(serialize({"version":VERSION,"incident_context":roles[-1],
                               "witnesses":sorted(e)}))
    return roles,e,context


def _body(context,e,head,count,migration_pin,runtime_head,reason_digest):
    admission._anchor(head,count)
    for pin in (migration_pin,runtime_head,reason_digest):
        check_hex(pin)
        if pin==ZERO:
            raise EvidenceRejected("invalid emergency stop binding")
    return {"version":VERSION,"context_digest":context,"migration_digest":migration_pin,
            "runtime_head":runtime_head,"event_head":head,"event_count":count,
            "reason_digest":reason_digest,"witness_ids":sorted(e),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _stopped_schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    expected = runtime.SCHEMAS+(("emergency_stop",STOP_SCHEMA),)
    if sorted(rows)!=sorted(("table",n,s.rstrip(";")) for n,s in expected):
        raise EvidenceRejected("unexpected stopped runtime schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected stopped journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("stopped runtime oversized")


def _read(con,policy,head,count,migration_pin,runtime_head,stop_pin):
    roles,e,context = policy
    check_hex(stop_pin)
    if stop_pin==ZERO:
        return runtime._replay(con,roles,head,count,migration_pin,runtime_head)
    _stopped_schema(con)
    state = runtime._replay_rows(con,roles,head,count,migration_pin,runtime_head)
    rows = con.execute("SELECT singleton,payload FROM emergency_stop LIMIT 2").fetchall()
    if len(rows)!=1 or rows[0][0]!=1:
        raise EvidenceRejected("missing emergency stop")
    doc = anchors._read(rows[0][1],stop_pin,FIELDS,e)
    anchors._equal(doc,_body(context,e,head,count,migration_pin,runtime_head,doc["reason_digest"]))
    return state


def emergency_stop(path,source,auditors,witnesses,keys,migration_pin,runtime_head,reason_digest):
    """Stop only a verified exact local state, irrespective of publication availability."""
    policy = _policy(path,source,auditors,witnesses)
    roles,e,context = policy
    bundle._signers(keys,e)
    try:
        with closing(segments._connect(source["local"],False)) as con:
            con.execute("BEGIN IMMEDIATE")
            runtime._replay(con,roles,source["head"],source["count"],migration_pin,runtime_head)
            raw = bundle._signed(_body(context,e,source["head"],source["count"],
                                      migration_pin,runtime_head,reason_digest),keys)
            pin = digest(raw)
            con.execute(STOP_SCHEMA)
            con.execute("INSERT INTO emergency_stop VALUES (1,?)",(raw,))
            _read(con,policy,source["head"],source["count"],migration_pin,runtime_head,pin)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic emergency stop denied") from exc
    return {"status":"LOCAL_EMERGENCY_STOP_REQUIRES_INDEPENDENT_PIN","stop":raw,
            "stop_pin":pin,"head":source["head"],"count":source["count"],
            "runtime_head":runtime_head,"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect(path,source,auditors,witnesses,migration_pin,runtime_head,stop_pin):
    policy = _policy(path,source,auditors,witnesses)
    try:
        with closing(segments._connect(source["local"],True)) as con:
            con.execute("BEGIN")
            state = _read(con,policy,source["head"],source["count"],migration_pin,runtime_head,stop_pin)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("local historical inspection unavailable") from exc
    return {"status":"VERIFIED_STOPPED_LOCAL_RUNTIME" if stop_pin!=ZERO else "VERIFIED_LOCAL_RUNTIME_ONLY",
            "stopped":stop_pin!=ZERO,"stop_pin":stop_pin,"head":source["head"],
            "count":source["count"],"runtime_head":runtime_head,**publication._summary(state),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_runtime(path,source,auditors,witnesses,migration_pin,prior_runtime_head,
                    expected_event_digest,stop_pin):
    """Recover exactly one committed successor of the supplied prior local pin."""
    policy = _policy(path,source,auditors,witnesses)
    roles = policy[0]
    admission._anchor(source["head"],source["count"])
    check_hex(expected_event_digest)
    seq = source["count"]+1
    try:
        with closing(segments._connect(source["local"],True)) as con:
            con.execute("BEGIN")
            row = con.execute("SELECT proof_digest,payload FROM runtime_proofs WHERE sequence=?",(seq,)).fetchone()
            if row is None:
                raise EvidenceRejected("expected committed runtime successor unavailable")
            pin,raw = row
            _read(con,policy,expected_event_digest,seq,migration_pin,pin,stop_pin)
            doc = anchors._read(raw,pin,runtime.FIELDS,roles[0])
            if (doc["prior_event"]!=source["head"] or doc["previous_proof"]!=prior_runtime_head
                    or doc["event_digest"]!=expected_event_digest):
                raise EvidenceRejected("runtime successor differs from independent expectation")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("runtime successor recovery unavailable") from exc
    return {"status":"RECOVERED_RUNTIME_SUCCESSOR_REQUIRES_INDEPENDENT_PIN",
            "head":expected_event_digest,"count":seq,"runtime_head":pin,"proof":raw,
            "migration_pin":migration_pin,"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recover_publication(path,source,auditors,witnesses,migration_pin,runtime_head,stop_pin,
                        expected_event_digest):
    """Recover only the exact next published receipt; never advance pins automatically."""
    policy = _policy(path,source,auditors,witnesses)
    g,p,_,context,pc,_ = policy[0]
    admission._anchor(source["receipt_head"],source["receipt_count"])
    check_hex(expected_event_digest)
    seq = source["receipt_count"]+1
    try:
        with closing(segments._connect(source["path"],True)) as ext:
            ext.execute("BEGIN")
            row = ext.execute("SELECT receipt_digest,event_digest,receipt FROM admission_publications "
                              "WHERE sequence=?",(seq,)).fetchone()
            if row is None or row[1]!=expected_event_digest:
                raise EvidenceRejected("expected committed publication successor unavailable")
            pin,ep,raw = row
            remote,_ = publication._replay(ext,g,p,context,pc,pin,seq)
            signed = anchors._read(raw,pin,publication.FIELDS,p)
            if signed["previous_receipt"]!=source["receipt_head"]:
                raise EvidenceRejected("publication predecessor mismatch")
            with closing(segments._connect(source["local"],True)) as con:
                con.execute("BEGIN")
                _read(con,policy,source["head"],source["count"],migration_pin,runtime_head,stop_pin)
                if runtime._events(con)[1:seq+1]!=remote:
                    raise EvidenceRejected("publication successor conflicts with local history")
                con.execute("COMMIT")
            ext.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("publication successor recovery unavailable") from exc
    return {"status":"RECOVERED_PUBLICATION_SUCCESSOR_REQUIRES_INDEPENDENT_PIN",
            "receipt_head":pin,"receipt_count":seq,"event_digest":ep,"receipt":raw,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect_receipt(path,source,auditors,witnesses,migration_pin,runtime_head,stop_pin,
                    header,header_pin,args,recipient_key,receipt_pin,receipt_nonce):
    """Historical cryptographic receipt verification, even after stop or revocation."""
    policy = _policy(path,source,auditors,witnesses)
    check_hex(receipt_pin)
    try:
        with closing(segments._connect(source["local"],True)) as con:
            con.execute("BEGIN")
            state = _read(con,policy,source["head"],source["count"],migration_pin,runtime_head,stop_pin)
            doc,cipher,e = runtime._session(source,header,header_pin,args,recipient_key,state,False)
            if state["receipts"].get(header_pin)!=receipt_pin:
                raise EvidenceRejected("independent historical receipt pin mismatch")
            raw = con.execute("SELECT receipt FROM admitted_receipts WHERE header_digest=?",(header_pin,)).fetchone()[0]
            result = transport._verify(admission._scan(con,doc,header_pin,cipher,True),args)
            signed = anchors._read(raw,receipt_pin,transport.R_FIELDS,bundle._roster(args["trust"]["recipients"]))
            anchors._equal(signed,transport._receipt(doc,header_pin,result,receipt_nonce))
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("historical runtime receipt unavailable") from exc
    return {**result,"status":"VERIFIED_HISTORICAL_RUNTIME_RECEIPT","receipt_digest":receipt_pin,
            "stopped":stop_pin!=ZERO,"currently_active":e["recipient"] in state["active"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
