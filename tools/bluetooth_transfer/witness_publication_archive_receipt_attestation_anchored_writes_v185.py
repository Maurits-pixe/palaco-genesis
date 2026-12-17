"""v18.5 mandatory anchored writes and durable global progress chain.

Every new ciphertext or receipt is committed with a signed delta checkpoint.
Caller retains independent migration, device and progress head/count pins.
No external publication, automatic authorization or release.
"""
from __future__ import annotations

from contextlib import closing
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, public_raw, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_progress_anchors_v184 as anchors

gate = anchors.gate
registry = anchors.registry
transfer = anchors.transfer
bundle = anchors.bundle
MIGRATION = "PALACO-BT-CI-ANCHORED-WRITES-MIGRATION-V1"
VERSION = "PALACO-BT-CI-ATOMIC-PROGRESS-DELTA-V1"
M_FIELDS = {"version","registry_id","governor_ids","witness_ids","head","count",
            "previous_migration","schema_digest","decision","authorization","signatures"}
FIELDS = {"version","migration_digest","sequence","previous_digest","registry_head",
          "registry_count","transcript","header_digest","action","index","payload_digest",
          "witness_ids","decision","authorization","signatures"}
MAX_RECORDS = 65536+1024
MIGRATED = """CREATE TABLE anchored_migration (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 proof BLOB NOT NULL
);"""
LEDGER = """CREATE TABLE progress_deltas (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""
SCHEMAS = (("device_events",registry.SCHEMA),("reserved_segments",gate.SEGMENTS),
           ("reserved_completion",gate.COMPLETION),("anchored_migration",MIGRATED),
           ("progress_deltas",LEDGER))
SCHEMA_DIGEST = digest(serialize([s for _,s in SCHEMAS]))


def _anchor(head,count):
    check_hex(head)
    if (type(count) is not int or not 0 <= count <= MAX_RECORDS
            or (head == ZERO) != (count == 0)):
        raise EvidenceRejected("invalid independent progress ledger anchor")


def _migration_body(registry_id,g,w,head,count,previous):
    registry._anchor(head,count)
    check_hex(previous)
    return {"version":MIGRATION,"registry_id":registry_id,"governor_ids":sorted(g),
            "witness_ids":sorted(w),"head":head,"count":count,"previous_migration":previous,
            "schema_digest":SCHEMA_DIGEST,"decision":"HOLD","authorization":"DENY"}


def _schema(con):
    actual = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if sorted(actual) != sorted(("table",n,s.rstrip(";")) for n,s in SCHEMAS):
        raise EvidenceRejected("anchored schema required")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > transfer.MAX_DB):
        raise EvidenceRejected("anchored store capacity exceeded")


def migrate(path,registry_id,governors,witnesses,keys,head,count,proof,proof_pin):
    g,w = anchors._policy(registry_id,governors,witnesses)
    bundle._signers(keys,w)
    body = _migration_body(registry_id,g,w,head,count,proof_pin)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            anchors._migration(con,registry_id,g,w,head,count,proof,proof_pin)
            for table in ("reserved_segments","reserved_completion"):
                if con.execute("SELECT 1 FROM "+table+" LIMIT 1").fetchone() is not None:
                    raise EvidenceRejected("nonempty legacy transfers need explicit evidence migration")
            con.execute(MIGRATED)
            con.execute(LEDGER)
            raw = bundle._signed(body,keys)
            pin = digest(raw)
            con.execute("INSERT INTO anchored_migration VALUES (1,?)",(raw,))
            _replay(con,registry_id,g,w,head,count,pin,ZERO,0)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchored schema migration denied") from exc
    return {"status":"LOCAL_ANCHORED_MIGRATION_REQUIRES_INDEPENDENT_PIN",
            "migration":raw,"migration_pin":pin,"progress_head":ZERO,"progress_count":0,
            "decision":"HOLD","authorization":"DENY"}


def _body(migration_pin,seq,previous,head,count,transcript,header,action,index,payload,w):
    _anchor(previous,seq-1 if type(seq) is int else None)
    if not 1 <= seq <= MAX_RECORDS:
        raise EvidenceRejected("progress ledger capacity exceeded")
    registry._anchor(head,count)
    for pin in (migration_pin,transcript,header,payload):
        check_hex(pin)
    if (type(action) is not str or action not in ("SEGMENT","COMPLETE")
            or type(index) is not int
            or (action == "SEGMENT" and not 0 <= index < anchors.MAX_SEGMENTS)
            or (action == "COMPLETE" and index != -1)):
        raise EvidenceRejected("invalid progress delta")
    return {"version":VERSION,"migration_digest":migration_pin,"sequence":seq,
            "previous_digest":previous,"registry_head":head,"registry_count":count,
            "transcript":transcript,"header_digest":header,"action":action,"index":index,
            "payload_digest":payload,"witness_ids":sorted(w),"decision":"HOLD","authorization":"DENY"}


def _replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count):
    _anchor(progress_head,progress_count)
    _schema(con)
    state = registry._read_events(con,registry_id,g,head,count,gate._body,gate._apply)
    if set(w) & (set(state["active"]) | state["revoked"]):
        raise EvidenceRejected("checkpoint witnesses overlap historical devices")
    marker = con.execute("SELECT singleton,proof FROM anchored_migration LIMIT 2").fetchall()
    if len(marker) != 1 or marker[0][0] != 1:
        raise EvidenceRejected("missing anchored migration")
    m = anchors._read(marker[0][1],migration_pin,M_FIELDS,w)
    anchors._equal(m,_migration_body(registry_id,g,w,m["head"],m["count"],m["previous_migration"]))
    anchors._prefix(con,head,count,m["head"],m["count"])
    # The registry replay above authenticates every event. Derive historical
    # reservation/revocation positions from that exact verified snapshot.
    reservations,revocations,prefixes = {},{}, {0:ZERO}
    for seq,pin,raw in con.execute("SELECT sequence,event_digest,payload FROM device_events ORDER BY sequence"):
        doc = strictly_parse(raw,registry.FIELDS)
        prefixes[seq] = pin
        if doc["action"] == "RESERVE_SESSION":
            reservations[doc["evidence"]["transcript"]] = seq
        elif doc["action"] == "REVOKE":
            revocations[doc["evidence"]["device_id"]] = seq
    rows = con.execute("SELECT sequence,record_digest,payload FROM progress_deltas ORDER BY sequence "
                       "LIMIT ?",(MAX_RECORDS+1,))
    expected,completed = {},{}
    previous,prior_count,seen = ZERO,m["count"],0
    for seq,(number,pin,raw) in enumerate(rows,1):
        if seq > progress_count:
            raise EvidenceRejected("unexpected progress successor")
        d = anchors._read(raw,pin,FIELDS,w)
        body = _body(migration_pin,seq,previous,d["registry_head"],d["registry_count"],
                     d["transcript"],d["header_digest"],d["action"],d["index"],d["payload_digest"],w)
        anchors._equal(d,body)
        t,n = d["transcript"],d["registry_count"]
        record = state["sessions"].get(t)
        if (number != seq or n < prior_count or prefixes.get(n) != d["registry_head"]
                or record is None or t not in reservations or reservations[t] > n
                or record["header_digest"] != d["header_digest"] or t in completed
                or any(revocations.get(record[k],count+1) <= n for k in ("sender","receiver"))):
            raise EvidenceRejected("invalid historical progress context")
        if d["action"] == "SEGMENT":
            key = (t,d["index"])
            if key in expected:
                raise EvidenceRejected("duplicate anchored segment")
            expected[key] = d["payload_digest"]
        else:
            if not any(k[0] == t for k in expected):
                raise EvidenceRejected("completion lacks anchored segments")
            completed[t] = d["payload_digest"]
        previous,prior_count,seen = pin,n,seq
    if seen != progress_count or previous != progress_head:
        raise EvidenceRejected("progress ledger rollback or split history")
    # Match the entire store, not merely a subset of a session.
    actual = {}
    for t,index,raw in con.execute("SELECT transcript,segment_index,ciphertext FROM reserved_segments"):
        if (t,index) not in expected or type(raw) is not bytes or digest(raw) != expected[t,index]:
            raise EvidenceRejected("unanchored or replaced ciphertext")
        actual[t,index] = expected[t,index]
    if actual != expected:
        raise EvidenceRejected("anchored ciphertext missing")
    receipts = {}
    for t,raw in con.execute("SELECT transcript,receipt FROM reserved_completion"):
        if t not in completed or type(raw) is not bytes or digest(raw) != completed[t]:
            raise EvidenceRejected("unanchored or replaced receipt")
        receipts[t] = completed[t]
    if receipts != completed:
        raise EvidenceRejected("anchored receipt missing")
    return state


def inspect(path,registry_id,governors,witnesses,head,count,migration_pin,progress_head,progress_count):
    g,w = anchors._policy(registry_id,governors,witnesses)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            _replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchored inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_PROGRESS_LEDGER","progress_head":progress_head,
            "progress_count":progress_count,"decision":"HOLD","authorization":"DENY"}


def _registry_append(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,derive,
                     witnesses,migration_pin,progress_head,progress_count):
    g,w = anchors._policy(registry_id,governors,witnesses)
    bundle._signers(keys,g)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,registry_id,g,w,prior_head,prior_count,migration_pin,progress_head,progress_count)
            evidence = derive(state)
            body = gate._body(registry_id,g,prior_count+1,prior_head,nonce,action,evidence)
            gate._apply(state,body)
            raw = bundle._signed(body,keys)
            pin = digest(raw)
            con.execute("INSERT INTO device_events VALUES (?,?,?,?)",(prior_count+1,pin,nonce,raw))
            _replay(con,registry_id,g,w,pin,prior_count+1,migration_pin,progress_head,progress_count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchored registry mutation denied") from exc
    return {"status":"LOCAL_DEVICE_EVENT_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"decision":"HOLD","authorization":"DENY"}


def device_event(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,device,
                 witnesses,migration_pin,progress_head,progress_count):
    if action not in ("ADMIT","REVOKE") or not isinstance(device,Ed25519PublicKey):
        raise EvidenceRejected("device admission or revocation required")
    evidence = {"device_id":public_id(device),"public_key":public_raw(device).hex()}
    return _registry_append(path,registry_id,governors,keys,prior_head,prior_count,nonce,
                            action,lambda _:evidence,witnesses,migration_pin,progress_head,progress_count)


def reserve(path,registry_id,governors,keys,prior_head,prior_count,nonce,
            args,offer_raw,answer_raw,finish_raw,ephemeral,sender,receiver_key,
            header,header_pin,binding,witnesses,migration_pin,progress_head,progress_count):
    def append_fn(*a):
        return _registry_append(*a,witnesses,migration_pin,progress_head,progress_count)
    return gate._reserve_with(append_fn,path,registry_id,governors,keys,prior_head,prior_count,nonce,
                              args,offer_raw,answer_raw,finish_raw,ephemeral,sender,receiver_key,
                              header,header_pin,binding)


def _commit_delta(con,registry_id,g,w,keys,head,count,migration_pin,progress_head,progress_count,
                  t,params,action,index,raw):
    body = _body(migration_pin,progress_count+1,progress_head,head,count,t,
                 params["header_pin"],action,index,digest(raw),w)
    checkpoint = bundle._signed(body,keys)
    pin = digest(checkpoint)
    con.execute("INSERT INTO progress_deltas VALUES (?,?,?)",(progress_count+1,pin,checkpoint))
    _replay(con,registry_id,g,w,head,count,migration_pin,pin,progress_count+1)
    return {"progress_head":pin,"progress_count":progress_count+1,"checkpoint":checkpoint}


def accept(path,registry_id,governors,witnesses,keys,head,count,migration_pin,progress_head,
           progress_count,context,index,ciphertext):
    g,w = anchors._policy(registry_id,governors,witnesses)
    bundle._signers(keys,w)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count)
            t,params,doc,cipher,active = anchors._session(state,context,w)
            if not active or gate._complete(con,t) is not None:
                raise EvidenceRejected("active incomplete reserved session required")
            transfer._decrypt(cipher,doc,params["header_pin"],index,ciphertext)
            old = con.execute("SELECT ciphertext FROM reserved_segments WHERE transcript=? AND segment_index=?",
                              (t,index)).fetchone()
            if old is not None:
                if old != (ciphertext,):
                    raise EvidenceRejected("conflicting duplicate ciphertext")
                result = {"status":"IDENTICAL_ANCHORED_SEGMENT","progress_head":progress_head,
                          "progress_count":progress_count}
            else:
                con.execute("INSERT INTO reserved_segments VALUES (?,?,?)",(t,index,ciphertext))
                result = {"status":"LOCAL_ANCHORED_SEGMENT_REQUIRES_INDEPENDENT_PIN",
                          **_commit_delta(con,registry_id,g,w,keys,head,count,migration_pin,
                                          progress_head,progress_count,t,params,"SEGMENT",index,ciphertext)}
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic anchored segment denied") from exc
    return {**result,"decision":"HOLD","authorization":"DENY"}


def finalize(path,registry_id,governors,witnesses,keys,head,count,migration_pin,progress_head,
             progress_count,context,recipient_keys,receipt_nonce):
    g,w = anchors._policy(registry_id,governors,witnesses)
    bundle._signers(keys,w)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count)
            t,params,doc,cipher,active = anchors._session(state,context,w)
            if not active or gate._complete(con,t) is not None:
                raise EvidenceRejected("active incomplete reserved session required")
            bundle._signers(recipient_keys,params["args"]["recipients"])
            raw = gate._scan(con,t,doc,params["header_pin"],cipher,True)
            verified = bundle.verify(raw=raw,**params["args"])
            receipt = bundle._signed(transfer._receipt_body(doc,params["header_pin"],verified,receipt_nonce),
                                     recipient_keys)
            con.execute("INSERT INTO reserved_completion VALUES (?,?)",(t,receipt))
            result = _commit_delta(con,registry_id,g,w,keys,head,count,migration_pin,
                                   progress_head,progress_count,t,params,"COMPLETE",-1,receipt)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic anchored completion denied") from exc
    return {**result,"status":"LOCAL_ANCHORED_COMPLETION_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_digest":digest(receipt),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def progress(path,registry_id,governors,witnesses,head,count,migration_pin,progress_head,
             progress_count,context,receipt_nonce=None):
    g,w = anchors._policy(registry_id,governors,witnesses)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _replay(con,registry_id,g,w,head,count,migration_pin,progress_head,progress_count)
            t,params,doc,cipher,active = anchors._session(state,context,w)
            missing = gate._scan(con,t,doc,params["header_pin"],cipher)
            receipt = gate._complete(con,t)
            if receipt is not None:
                anchors._receipt(con,t,params,doc,cipher,receipt,receipt_nonce)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("anchored progress unavailable") from exc
    return {"status":"VERIFIED_ANCHORED_PROGRESS","missing":missing,"received":doc["segments"]-len(missing),
            "currently_active":active,"receipt_digest":ZERO if receipt is None else digest(receipt),
            "progress_head":progress_head,"progress_count":progress_count,"decision":"HOLD","authorization":"DENY"}
