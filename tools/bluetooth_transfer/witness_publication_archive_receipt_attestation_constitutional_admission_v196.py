"""v19.6 pinned recipient admission and atomic session/segment custody.

One authoritative reference SQLite store per independently pinned registry.
All mutations carry two governor signatures. No global legacy API freeze,
distributed registry, or automatic authority.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_transport_v195 as transport

segments = transport.segments
bundle = transport.bundle
anchors = transport.anchors
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-ADMISSION-V1"
MAX_EVENTS = 65536+1024
FIELDS = {"version","context_digest","sequence","previous_digest","action","evidence",
          "governor_ids","quarantine","decision","authorization","signatures"}
SCHEMAS = (
    ("admission_events","""CREATE TABLE admission_events (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""),
    ("admitted_headers","""CREATE TABLE admitted_headers (
 header_digest TEXT PRIMARY KEY NOT NULL,
 payload BLOB NOT NULL
);"""),
    ("admitted_segments","""CREATE TABLE admitted_segments (
 header_digest TEXT NOT NULL,
 segment_index INTEGER NOT NULL CHECK(segment_index >= 0),
 ciphertext BLOB NOT NULL,
 PRIMARY KEY(header_digest,segment_index)
);"""),
    ("admitted_receipts","""CREATE TABLE admitted_receipts (
 header_digest TEXT PRIMARY KEY NOT NULL,
 receipt BLOB NOT NULL
);""")
)


def _policy(registry_id,governors,trust):
    check_hex(registry_id)
    g = bundle._roster(governors)
    if type(trust) is not dict or set(trust)!=transport.dossier.TRUST_FIELDS:
        raise EvidenceRejected("exact independently trusted dossier policy required")
    policy = trust["policy"]
    a,b,p,i,pc,_ = transport.dossier.archive._policy(policy,trust["auditors"])
    r,q,rc,qc = transport.dossier.master.rp._policy(policy,i,trust["reviewers"],
        trust["recovery_publishers"],trust["recovery_publication_id"])
    names = ("council","witnesses","publishers","conflict_auditors","exporters","recipients")
    rosters = [a,b,p,i,r,q]+[bundle._roster(trust[k]) for k in names]
    used = set(g)
    for roster in rosters:
        if used & set(roster):
            raise EvidenceRejected("admission governance or evidence role overlap")
        used.update(roster)
    check_hex(trust["publication_id"])
    context = digest(serialize({"version":VERSION,"registry_id":registry_id,
        "governors":sorted(g),"progress_context":pc,"recovery_context":qc,
        "publication_id":trust["publication_id"],
        "roles":{k:sorted(trust[k]) for k in names}}))
    return g,context


def _anchor(head,count):
    check_hex(head)
    if (type(count) is not int or not 0<=count<=MAX_EVENTS
            or (head==ZERO)!=(count==0)):
        raise EvidenceRejected("invalid independent admission anchor")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("admission destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("BEGIN IMMEDIATE")
        for _,sql in SCHEMAS:
            con.execute(sql)
        con.execute("COMMIT")


def _schema(con):
    actual = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if sorted(actual)!=sorted(("table",n,s.rstrip(";")) for n,s in SCHEMAS):
        raise EvidenceRejected("unexpected admission schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("admission store capacity exceeded")


def _body(context,seq,previous,action,evidence,g):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_EVENTS or type(evidence) is not dict:
        raise EvidenceRejected("invalid admission event")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"action":action,"evidence":evidence,
            "governor_ids":sorted(g),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _apply(state,action,e):
    fields = {"ADMIT":{"recipient"},"REVOKE":{"recipient"},
              "RESERVE":{"recipient","header","transfer","bundle","nonce","segments"},
              "SEGMENT":{"header","index","digest"},"COMPLETE":{"header","digest"}}
    if type(action) is not str or action not in fields or set(e)!=fields[action]:
        raise EvidenceRejected("invalid admission action fields")
    for k,v in e.items():
        if k not in ("index","segments"):
            check_hex(v)
    if action=="ADMIT":
        if e["recipient"] in state["active"] or e["recipient"] in state["revoked"]:
            raise EvidenceRejected("recipient already admitted or permanently revoked")
        state["active"].add(e["recipient"])
    elif action=="REVOKE":
        if e["recipient"] not in state["active"]:
            raise EvidenceRejected("recipient not active")
        state["active"].remove(e["recipient"])
        state["revoked"].add(e["recipient"])
    elif action=="RESERVE":
        h = e["header"]
        pair = (e["bundle"],e["nonce"])
        if (e["recipient"] not in state["active"] or h in state["sessions"]
                or e["transfer"] in state["transfers"] or pair in state["bundles"]
                or type(e["segments"]) is not int or not 1<=e["segments"]<=65536):
            raise EvidenceRejected("inactive recipient or reused session/dossier")
        state["sessions"][h] = e
        state["transfers"].add(e["transfer"])
        state["bundles"].add(pair)
        state["indices"][h] = set()
    else:
        h = e["header"]
        session = state["sessions"].get(h)
        if session is None or session["recipient"] not in state["active"] or h in state["receipts"]:
            raise EvidenceRejected("session not writable")
        if action=="SEGMENT":
            idx = e["index"]
            if type(idx) is not int or not 0<=idx<session["segments"] or idx in state["indices"][h]:
                raise EvidenceRejected("duplicate or invalid segment")
            state["segments"][h,idx] = e["digest"]
            state["indices"][h].add(idx)
        else:
            if len(state["indices"][h])!=session["segments"]:
                raise EvidenceRejected("incomplete signed session")
            state["receipts"][h] = e["digest"]


def _replay(con,g,context,head,count):
    _anchor(head,count)
    _schema(con)
    return _replay_rows(con,g,context,head,count)


def _replay_rows(con,g,context,head,count):
    _anchor(head,count)
    state = {"active":set(),"revoked":set(),"sessions":{},"transfers":set(),
             "bundles":set(),"segments":{},"indices":{},"receipts":{}}
    previous,seen = ZERO,0
    for seq,(number,pin,raw) in enumerate(con.execute(
            "SELECT sequence,event_digest,payload FROM admission_events ORDER BY sequence LIMIT ?",
            (MAX_EVENTS+1,)),1):
        if seq>count or number!=seq:
            raise EvidenceRejected("admission sequence mismatch")
        doc = anchors._read(raw,pin,FIELDS,g)
        anchors._equal(doc,_body(context,seq,previous,doc["action"],doc["evidence"],g))
        _apply(state,doc["action"],doc["evidence"])
        previous,seen = pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("admission rollback or conflicting history")
    headers = set()
    for h,raw in con.execute("SELECT header_digest,payload FROM admitted_headers"):
        if h not in state["sessions"] or type(raw) is not bytes or digest(raw)!=h:
            raise EvidenceRejected("unanchored or replaced header")
        headers.add(h)
    if headers!=set(state["sessions"]):
        raise EvidenceRejected("anchored header missing")
    actual = {}
    for h,i,raw in con.execute("SELECT header_digest,segment_index,ciphertext FROM admitted_segments"):
        if (h,i) not in state["segments"] or type(raw) is not bytes or digest(raw)!=state["segments"][h,i]:
            raise EvidenceRejected("unanchored or replaced ciphertext")
        actual[h,i] = state["segments"][h,i]
    if actual!=state["segments"]:
        raise EvidenceRejected("anchored ciphertext missing")
    receipts = {}
    for h,raw in con.execute("SELECT header_digest,receipt FROM admitted_receipts"):
        if h not in state["receipts"] or type(raw) is not bytes or digest(raw)!=state["receipts"][h]:
            raise EvidenceRejected("unanchored or replaced receipt")
        receipts[h] = state["receipts"][h]
    if receipts!=state["receipts"]:
        raise EvidenceRejected("anchored receipt missing")
    return state


def _commit(con,g,context,keys,head,count,state,action,evidence):
    _apply(state,action,evidence)
    raw = bundle._signed(_body(context,count+1,head,action,evidence,g),keys)
    pin = digest(raw)
    con.execute("INSERT INTO admission_events VALUES (?,?,?)",(count+1,pin,raw))
    _replay(con,g,context,pin,count+1)
    con.execute("COMMIT")
    return {"head":pin,"count":count+1,"record":raw,"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def recipient_event(path,registry_id,governors,trust,keys,head,count,action,recipient):
    g,context = _policy(registry_id,governors,trust)
    bundle._signers(keys,g)
    if action not in ("ADMIT","REVOKE"):
        raise EvidenceRejected("invalid recipient action")
    e = {"recipient":digest(transport._public(recipient))}
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,g,context,head,count)
            return _commit(con,g,context,keys,head,count,state,action,e)
    except sqlite3.Error as exc:
        raise EvidenceRejected("recipient event denied") from exc


def _session(header,header_pin,args,recipient_key,state,writable=True):
    doc,cipher = transport._receiver(header,header_pin,args,recipient_key)
    e = {"recipient":args["recipient_pin"],"header":header_pin,"transfer":doc["transfer_id"],
         "bundle":doc["bundle_digest"],"nonce":doc["nonce"],"segments":doc["segments"]}
    if state is not None:
        if state["sessions"].get(header_pin)!=e:
            raise EvidenceRejected("session not reserved")
        if writable and (e["recipient"] not in state["active"] or header_pin in state["receipts"]):
            raise EvidenceRejected("revoked or completed session")
    return doc,cipher,e


def reserve(path,registry_id,governors,keys,head,count,header,header_pin,args,recipient_key):
    g,context = _policy(registry_id,governors,args["trust"])
    bundle._signers(keys,g)
    _,_,e = _session(header,header_pin,args,recipient_key,None)
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,g,context,head,count)
            con.execute("INSERT INTO admitted_headers VALUES (?,?)",(header_pin,header))
            return _commit(con,g,context,keys,head,count,state,"RESERVE",e)
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic reservation denied") from exc


def accept(path,registry_id,governors,keys,head,count,header,header_pin,args,recipient_key,index,ciphertext):
    g,context = _policy(registry_id,governors,args["trust"])
    bundle._signers(keys,g)
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,g,context,head,count)
            doc,cipher,_ = _session(header,header_pin,args,recipient_key,state)
            segments._decrypt(cipher,doc,header_pin,index,ciphertext)
            old = con.execute("SELECT ciphertext FROM admitted_segments WHERE header_digest=? AND segment_index=?",
                              (header_pin,index)).fetchone()
            if old is not None:
                if old!=(ciphertext,):
                    raise EvidenceRejected("conflicting duplicate ciphertext")
                con.execute("COMMIT")
                return {"head":head,"count":count,"status":"IDENTICAL_SEGMENT",
                        "quarantine":True,"decision":"HOLD","authorization":"DENY"}
            con.execute("INSERT INTO admitted_segments VALUES (?,?,?)",(header_pin,index,ciphertext))
            return _commit(con,g,context,keys,head,count,state,"SEGMENT",
                           {"header":header_pin,"index":index,"digest":digest(ciphertext)})
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic anchored ciphertext denied") from exc


def _scan(con,doc,pin,cipher,assemble=False):
    found,parts = set(),[]
    for i,raw in con.execute("SELECT segment_index,ciphertext FROM admitted_segments "
                             "WHERE header_digest=? ORDER BY segment_index",(pin,)):
        plain = segments._decrypt(cipher,doc,pin,i,raw)
        found.add(i)
        if assemble:
            parts.append(plain)
    missing = tuple(i for i in range(doc["segments"]) if i not in found)
    if not assemble:
        return missing
    if missing:
        raise EvidenceRejected("dossier incomplete")
    raw = b"".join(parts)
    if len(raw)!=doc["size"] or digest(raw)!=doc["bundle_digest"]:
        raise EvidenceRejected("dossier reconstruction mismatch")
    return raw


def finalize(path,registry_id,governors,keys,head,count,header,header_pin,args,recipient_key,
             recipient_keys,receipt_nonce):
    g,context = _policy(registry_id,governors,args["trust"])
    bundle._signers(keys,g)
    bundle._signers(recipient_keys,bundle._roster(args["trust"]["recipients"]))
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,g,context,head,count)
            doc,cipher,_ = _session(header,header_pin,args,recipient_key,state)
            result = transport._verify(_scan(con,doc,header_pin,cipher,True),args)
            receipt = bundle._signed(transport._receipt(doc,header_pin,result,receipt_nonce),recipient_keys)
            con.execute("INSERT INTO admitted_receipts VALUES (?,?)",(header_pin,receipt))
            out = _commit(con,g,context,keys,head,count,state,"COMPLETE",
                          {"header":header_pin,"digest":digest(receipt)})
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic anchored completion denied") from exc
    return {**out,"receipt":receipt,"receipt_digest":digest(receipt)}


def progress(path,registry_id,governors,head,count,header,header_pin,args,recipient_key,receipt_nonce=None):
    g,context = _policy(registry_id,governors,args["trust"])
    try:
        with closing(segments._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _replay(con,g,context,head,count)
            doc,cipher,e = _session(header,header_pin,args,recipient_key,state,False)
            missing = _scan(con,doc,header_pin,cipher)
            pin = state["receipts"].get(header_pin)
            if pin is not None:
                result = transport._verify(_scan(con,doc,header_pin,cipher,True),args)
                raw = con.execute("SELECT receipt FROM admitted_receipts WHERE header_digest=?",(header_pin,)).fetchone()[0]
                signed = anchors._read(raw,pin,transport.R_FIELDS,bundle._roster(args["trust"]["recipients"]))
                anchors._equal(signed,transport._receipt(doc,header_pin,result,receipt_nonce))
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchored progress inspection unavailable") from exc
    return {"head":head,"count":count,"received":doc["segments"]-len(missing),"missing":missing,
            "currently_active":e["recipient"] in state["active"],"receipt_digest":pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
