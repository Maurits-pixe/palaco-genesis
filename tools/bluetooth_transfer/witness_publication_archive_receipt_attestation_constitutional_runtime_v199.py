"""v19.9 mandatory publication and incident gate on migrated reference stores.

Old public writers fail their exact-schema check. Independent event,
migration, runtime-proof and publication pins are still required.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_admission_gate_v198 as gate

publication = gate.publication
admission = gate.admission
transport = admission.transport
segments = gate.segments
bundle = gate.bundle
anchors = gate.anchors
MIGRATION = "PALACO-BT-CI-ADMISSION-RUNTIME-MIGRATION-V1"
VERSION = "PALACO-BT-CI-ADMISSION-RUNTIME-PROOF-V1"
M_FIELDS = {"version","context_digest","base_head","base_count","receipt_head",
            "conflict_head","conflict_count","schema_digest","governor_ids",
            "quarantine","decision","authorization","signatures"}
FIELDS = {"version","migration_digest","sequence","previous_proof","event_digest",
          "prior_event","prior_receipt","conflict_head","conflict_count",
          "governor_ids","quarantine","decision","authorization","signatures"}
EXTRA = (
    ("runtime_migration","""CREATE TABLE runtime_migration (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 payload BLOB NOT NULL
);"""),
    ("runtime_proofs","""CREATE TABLE runtime_proofs (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 proof_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 prior_receipt BLOB NOT NULL
);""")
)
SCHEMAS = admission.SCHEMAS+EXTRA


def _schema(con):
    actual = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if sorted(actual)!=sorted(("table",n,s.rstrip(";")) for n,s in SCHEMAS):
        raise EvidenceRejected("unexpected migrated runtime schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected runtime journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>segments.MAX_DB):
        raise EvidenceRejected("runtime capacity exceeded")


def _migration(roles,head,count,receipt_head):
    admission._anchor(head,count)
    admission._anchor(receipt_head,count)
    return {"version":MIGRATION,"context_digest":roles[-1],
            "base_head":head,"base_count":count,"receipt_head":receipt_head,
            "conflict_head":ZERO,"conflict_count":0,
            "schema_digest":digest(serialize(SCHEMAS)),"governor_ids":sorted(roles[0]),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _body(roles,migration_pin,seq,previous,event_pin,prior_event,prior_receipt):
    for pin in (migration_pin,previous,event_pin):
        check_hex(pin)
        if pin==ZERO:
            raise EvidenceRejected("invalid runtime proof digest")
    admission._anchor(prior_event,seq-1)
    admission._anchor(prior_receipt,seq-1)
    if not 1<=seq<=admission.MAX_EVENTS:
        raise EvidenceRejected("runtime sequence capacity exceeded")
    return {"version":VERSION,"migration_digest":migration_pin,"sequence":seq,
            "previous_proof":previous,"event_digest":event_pin,"prior_event":prior_event,
            "prior_receipt":prior_receipt,"conflict_head":ZERO,"conflict_count":0,
            "governor_ids":sorted(roles[0]),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _events(con):
    return (ZERO,)+tuple(pin for (pin,) in con.execute(
        "SELECT event_digest FROM admission_events ORDER BY sequence"))


def _replay(con,roles,head,count,migration_pin,runtime_head):
    _schema(con)
    return _replay_rows(con,roles,head,count,migration_pin,runtime_head)


def _replay_rows(con,roles,head,count,migration_pin,runtime_head):
    check_hex(runtime_head)
    g,p,_,context,pc,_ = roles
    state = admission._replay_rows(con,g,context,head,count)
    rows = con.execute("SELECT singleton,payload FROM runtime_migration LIMIT 2").fetchall()
    if len(rows)!=1 or rows[0][0]!=1:
        raise EvidenceRejected("missing runtime migration")
    doc = anchors._read(rows[0][1],migration_pin,M_FIELDS,g)
    base = doc["base_count"]
    anchors._equal(doc,_migration(roles,doc["base_head"],base,doc["receipt_head"]))
    history = _events(con)
    if base>count or history[base]!=doc["base_head"]:
        raise EvidenceRejected("legacy migration prefix replaced")
    prev,receipt_previous,seen = migration_pin,doc["receipt_head"],base
    for seq,(number,pin,raw,receipt) in enumerate(con.execute(
            "SELECT sequence,proof_digest,payload,prior_receipt FROM runtime_proofs ORDER BY sequence "
            "LIMIT ?",(admission.MAX_EVENTS+1,)),base+1):
        if seq>count or seq!=number:
            raise EvidenceRejected("runtime proof sequence mismatch")
        if seq==1:
            if receipt!=b"":
                raise EvidenceRejected("unexpected genesis publication")
            rp = ZERO
        else:
            if type(receipt) is not bytes:
                raise EvidenceRejected("invalid predecessor receipt")
            rp = digest(receipt)
            signed = anchors._read(receipt,rp,publication.FIELDS,p)
            expected_previous = signed["previous_receipt"] if seq==base+1 else receipt_previous
            anchors._equal(signed,publication._body(pc,seq-1,expected_previous,history[seq-1],p))
            if seq==base+1 and rp!=doc["receipt_head"]:
                raise EvidenceRejected("migration publication anchor replaced")
        proof = anchors._read(raw,pin,FIELDS,g)
        anchors._equal(proof,_body(roles,migration_pin,seq,prev,history[seq],history[seq-1],rp))
        prev,receipt_previous,seen = pin,rp,seq
    if seen!=count or prev!=runtime_head:
        raise EvidenceRejected("runtime proof rollback or split history")
    return state


@contextmanager
def _locked(path,source,auditors,conflict_head,conflict_count,write,publication_write=False):
    roles = gate._policy(path,source,auditors)
    g,p,_,context,pc,_ = roles
    try:
        # Same order as v19.8. The incident and publication snapshots remain
        # open across the local commit; no multi-store write transaction.
        with closing(segments._connect(path,True)) as inc:
            inc.execute("BEGIN")
            gate._replay(inc,roles,conflict_head,conflict_count)
            if conflict_count:
                raise EvidenceRejected("recorded admission conflict blocks runtime")
            with closing(segments._connect(source["path"],not publication_write)) as ext:
                ext.execute("BEGIN IMMEDIATE" if publication_write else "BEGIN")
                remote,_ = publication._replay(ext,g,p,context,pc,
                                               source["receipt_head"],source["receipt_count"])
                with closing(segments._connect(source["local"],not write)) as src:
                    src.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    yield roles,ext,src,remote
                    if publication_write:
                        ext.execute("COMMIT")
                        src.execute("COMMIT")
                    else:
                        src.execute("COMMIT")
                        ext.execute("COMMIT")
                inc.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("runtime transaction denied") from exc


def _matching(con,remote):
    if _events(con)[1:]!=remote:
        raise EvidenceRejected("complete matching admission publication required")


def migrate(path,source,auditors,conflict_head,conflict_count,keys):
    with _locked(path,source,auditors,conflict_head,conflict_count,True) as data:
        roles,_,src,remote = data
        g,_,_,context,_,_ = roles
        bundle._signers(keys,g)
        admission._replay(src,g,context,source["head"],source["count"])
        _matching(src,remote)
        for _,sql in EXTRA:
            src.execute(sql)
        raw = bundle._signed(_migration(roles,source["head"],source["count"],source["receipt_head"]),keys)
        pin = digest(raw)
        src.execute("INSERT INTO runtime_migration VALUES (1,?)",(raw,))
        _replay(src,roles,source["head"],source["count"],pin,pin)
    return {"migration":raw,"migration_pin":pin,"runtime_head":pin,
            "head":source["head"],"count":source["count"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


@contextmanager
def _writer(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head):
    with _locked(path,source,auditors,conflict_head,conflict_count,True) as data:
        roles,ext,src,remote = data
        bundle._signers(keys,roles[0])
        state = _replay(src,roles,source["head"],source["count"],migration_pin,runtime_head)
        _matching(src,remote)
        yield roles,ext,src,state


def _commit(data,source,keys,migration_pin,runtime_head,action,evidence):
    roles,ext,src,state = data
    g,_,_,context,_,_ = roles
    seq = source["count"]+1
    admission._apply(state,action,evidence)
    event = bundle._signed(admission._body(context,seq,source["head"],action,evidence,g),keys)
    ep = digest(event)
    receipt = b"" if seq==1 else ext.execute(
        "SELECT receipt FROM admission_publications WHERE sequence=?",(seq-1,)).fetchone()[0]
    proof = bundle._signed(_body(roles,migration_pin,seq,runtime_head,ep,
                                  source["head"],source["receipt_head"]),keys)
    rp = digest(proof)
    src.execute("INSERT INTO admission_events VALUES (?,?,?)",(seq,ep,event))
    src.execute("INSERT INTO runtime_proofs VALUES (?,?,?,?)",(seq,rp,proof,receipt))
    _replay(src,roles,ep,seq,migration_pin,rp)
    return {"head":ep,"count":seq,"record":event,"runtime_head":rp,
            "proof":proof,"migration_pin":migration_pin,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def recipient_event(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,
                    runtime_head,action,recipient):
    if action not in ("ADMIT","REVOKE"):
        raise EvidenceRejected("invalid runtime recipient action")
    e = {"recipient":digest(transport._public(recipient))}
    with _writer(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head) as data:
        return _commit(data,source,keys,migration_pin,runtime_head,action,e)


def _session(source,header,header_pin,args,recipient_key,state,writable=True):
    _,expected = admission._policy(source["registry_id"],source["governors"],source["trust"])
    _,actual = admission._policy(source["registry_id"],source["governors"],args["trust"])
    if actual!=expected:
        raise EvidenceRejected("runtime transport context mismatch")
    return admission._session(header,header_pin,args,recipient_key,state,writable)


def reserve(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head,
            header,header_pin,args,recipient_key):
    with _writer(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head) as data:
        _,_,src,_ = data
        _,_,e = _session(source,header,header_pin,args,recipient_key,None)
        src.execute("INSERT INTO admitted_headers VALUES (?,?)",(header_pin,header))
        return _commit(data,source,keys,migration_pin,runtime_head,"RESERVE",e)


def accept(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head,
           header,header_pin,args,recipient_key,index,ciphertext):
    with _writer(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head) as data:
        _,_,src,state = data
        doc,cipher,_ = _session(source,header,header_pin,args,recipient_key,state)
        segments._decrypt(cipher,doc,header_pin,index,ciphertext)
        old = src.execute("SELECT ciphertext FROM admitted_segments WHERE header_digest=? AND segment_index=?",
                          (header_pin,index)).fetchone()
        if old is not None:
            if old!=(ciphertext,):
                raise EvidenceRejected("conflicting duplicate ciphertext")
            return {"head":source["head"],"count":source["count"],"runtime_head":runtime_head,
                    "migration_pin":migration_pin,"status":"IDENTICAL_SEGMENT",
                    "quarantine":True,"decision":"HOLD","authorization":"DENY"}
        src.execute("INSERT INTO admitted_segments VALUES (?,?,?)",(header_pin,index,ciphertext))
        return _commit(data,source,keys,migration_pin,runtime_head,"SEGMENT",
                       {"header":header_pin,"index":index,"digest":digest(ciphertext)})


def finalize(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head,
             header,header_pin,args,recipient_key,recipient_keys,receipt_nonce):
    with _writer(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head) as data:
        _,_,src,state = data
        doc,cipher,_ = _session(source,header,header_pin,args,recipient_key,state)
        bundle._signers(recipient_keys,bundle._roster(args["trust"]["recipients"]))
        result = transport._verify(admission._scan(src,doc,header_pin,cipher,True),args)
        receipt = bundle._signed(transport._receipt(doc,header_pin,result,receipt_nonce),recipient_keys)
        src.execute("INSERT INTO admitted_receipts VALUES (?,?)",(header_pin,receipt))
        out = _commit(data,source,keys,migration_pin,runtime_head,"COMPLETE",
                      {"header":header_pin,"digest":digest(receipt)})
    return {**out,"receipt":receipt,"receipt_digest":digest(receipt)}


def publish(path,source,auditors,conflict_head,conflict_count,keys,migration_pin,runtime_head):
    with _locked(path,source,auditors,conflict_head,conflict_count,False,True) as data:
        roles,ext,src,remote = data
        g,p,_,context,pc,_ = roles
        bundle._signers(keys,p)
        _replay(src,roles,source["head"],source["count"],migration_pin,runtime_head)
        actual = _events(src)[1:]
        if publication._classify(actual,remote)!="LOCAL_ADMISSION_AWAITS_PUBLICATION":
            raise EvidenceRejected("compatible unpublished runtime event required")
        seq = source["receipt_count"]+1
        ep,event = src.execute("SELECT event_digest,payload FROM admission_events WHERE sequence=?",(seq,)).fetchone()
        receipt = bundle._signed(publication._body(pc,seq,source["receipt_head"],ep,p),keys)
        rp = digest(receipt)
        ext.execute("INSERT INTO admission_publications VALUES (?,?,?,?,?)",(seq,rp,ep,event,receipt))
        checked,_ = publication._replay(ext,g,p,context,pc,rp,seq)
        if checked!=actual[:seq]:
            raise EvidenceRejected("runtime publication prefix mismatch")
    return {"receipt":receipt,"receipt_head":rp,"receipt_count":seq,"event_digest":ep,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect(path,source,auditors,conflict_head,conflict_count,migration_pin,runtime_head):
    with _locked(path,source,auditors,conflict_head,conflict_count,False) as data:
        roles,_,src,remote = data
        state = _replay(src,roles,source["head"],source["count"],migration_pin,runtime_head)
        status = publication._classify(_events(src)[1:],remote)
    return {"status":status,"runtime_head":runtime_head,"migration_pin":migration_pin,
            **publication._summary(state),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def archive_conflict(path,source,auditors,keys,prior_head,prior_count,nonce,migration_pin,runtime_head):
    """Preserve both signed event chains; runtime proof custody is separate."""
    roles = gate._policy(path,source,auditors)
    g,p,a,context,pc,_ = roles
    bundle._signers(keys,a)
    try:
        with closing(segments._connect(path,False)) as inc:
            inc.execute("BEGIN IMMEDIATE")
            gate._replay(inc,roles,prior_head,prior_count)
            with closing(segments._connect(source["path"],True)) as ext:
                ext.execute("BEGIN")
                publication._replay(ext,g,p,context,pc,source["receipt_head"],source["receipt_count"])
                with closing(segments._connect(source["local"],True)) as src:
                    src.execute("BEGIN")
                    _replay(src,roles,source["head"],source["count"],migration_pin,runtime_head)
                    local = gate._encode(src.execute("SELECT payload FROM admission_events ORDER BY sequence"),1)
                    published = gate._encode(ext.execute("SELECT event,receipt FROM admission_publications ORDER BY sequence"),2)
                    evidence = gate._evidence(local,published,roles,source["head"],source["count"],
                                               source["receipt_head"],source["receipt_count"])
                    body = gate._body(roles,prior_count+1,prior_head,nonce,evidence)
                    raw = bundle._signed(body,keys)
                    pin = digest(raw)
                    inc.execute("INSERT INTO admission_conflicts VALUES (?,?,?,?,?,?,?)",
                                (prior_count+1,pin,body["incident_digest"],nonce,raw,local,published))
                    gate._replay(inc,roles,pin,prior_count+1)
                    inc.execute("COMMIT")
                    src.execute("COMMIT")
                ext.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("runtime conflict archive denied") from exc
    return {"head":pin,"count":prior_count+1,"record":raw,"classification":evidence["classification"],
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
