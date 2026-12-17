"""v18.3 integrated device admission and transfer reservation.

One SQLite lock serializes device revocation, session reservation, segment
writes and completion. Migrated schema is rejected by v18.2 public APIs.
No global legacy disable, external pin publication or release.
"""
from __future__ import annotations

from contextlib import closing
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, public_raw, serialize, strictly_parse, check_hex
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_device_registry_v182 as registry

exchange = registry.exchange
transfer = exchange.transfer
bundle = exchange.bundle
VERSION = "PALACO-BT-CI-RESERVED-DEVICE-SESSION-V1"
SEGMENTS = """CREATE TABLE reserved_segments (
 transcript TEXT NOT NULL,
 segment_index INTEGER NOT NULL CHECK(segment_index >= 0),
 ciphertext BLOB NOT NULL,
 PRIMARY KEY(transcript,segment_index)
);"""
COMPLETION = """CREATE TABLE reserved_completion (
 transcript TEXT PRIMARY KEY NOT NULL,
 receipt BLOB NOT NULL
);"""
# Global reference database cap, not a per-session quota.
MAX_DB = transfer.MAX_DB


def _body(registry_id,governors,sequence,previous,nonce,action,evidence):
    if action == "RESERVE_SESSION":
        body = registry._body(registry_id,governors,sequence,previous,nonce,
                              "CONSUME_SESSION",evidence)
        return {**body,"version":VERSION,"action":action}
    return registry._body(registry_id,governors,sequence,previous,nonce,action,evidence)


def _apply(state,body):
    if body["action"] == "RESERVE_SESSION":
        registry._apply(state,{**body,"action":"CONSUME_SESSION"})
        state.setdefault("reservations",set()).add(body["evidence"]["transcript"])
    else:
        registry._apply(state,body)


def _schema(con):
    expected = sorted([("table",n,sql.rstrip(";")) for n,sql in
                       (("device_events",registry.SCHEMA),("reserved_segments",SEGMENTS),
                        ("reserved_completion",COMPLETION))])
    actual = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if sorted(actual) != expected:
        raise EvidenceRejected("integrated device gate schema required")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("integrated transfer store capacity exceeded")


def _replay(con,registry_id,governors,head,count):
    _schema(con)
    state = registry._read_events(con,registry_id,governors,head,count,_body,_apply)
    for table in ("reserved_segments","reserved_completion"):
        # Names are fixed literals, not caller inputs.
        rows = con.execute("SELECT DISTINCT transcript FROM "+table+
                           " LIMIT ?",(registry.MAX_EVENTS+1,)).fetchall()
        if any(t not in state.get("reservations",set()) for (t,) in rows):
            raise EvidenceRejected("orphaned unreserved transfer data")
    return state


def migrate(path,registry_id,governors,head,count):
    """Freeze legacy registry APIs by atomically changing the exact schema."""
    governors = registry._policy(registry_id,governors)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            registry._replay(con,registry_id,governors,head,count)
            con.execute(SEGMENTS)
            con.execute(COMPLETION)
            _replay(con,registry_id,governors,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("integrated migration denied") from exc
    return {"status":"LOCAL_INTEGRATED_GATE_SCHEMA_MIGRATED","head":head,"count":count,
            "decision":"HOLD","authorization":"DENY"}


def _append(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,derive):
    governors = registry._policy(registry_id,governors)
    bundle._signers(keys,governors)
    registry._anchor(prior_head,prior_count)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = _replay(con,registry_id,governors,prior_head,prior_count)
            evidence = derive(state)
            body = _body(registry_id,governors,prior_count+1,prior_head,nonce,action,evidence)
            _apply(state,body)
            raw = bundle._signed(body,keys)
            pin = digest(raw)
            con.execute("INSERT INTO device_events VALUES (?,?,?,?)",(prior_count+1,pin,nonce,raw))
            _replay(con,registry_id,governors,pin,prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic integrated registry event denied") from exc
    return {"status":"LOCAL_INTEGRATED_EVENT_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"decision":"HOLD","authorization":"DENY"}


def device_event(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,device):
    if action not in ("ADMIT","REVOKE") or not isinstance(device,Ed25519PublicKey):
        raise EvidenceRejected("device admission or revocation required")
    evidence = {"device_id":public_id(device),"public_key":public_raw(device).hex()}
    return _append(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,
                   lambda state:evidence)


def reserve(path,registry_id,governors,keys,prior_head,prior_count,nonce,
            args,offer_raw,answer_raw,finish_raw,ephemeral,sender,receiver_key,
            header,header_pin,binding):
    return _reserve_with(_append,path,registry_id,governors,keys,prior_head,prior_count,nonce,
                         args,offer_raw,answer_raw,finish_raw,ephemeral,sender,receiver_key,
                         header,header_pin,binding)


def _reserve_with(append_fn,path,registry_id,governors,keys,prior_head,prior_count,nonce,
                  args,offer_raw,answer_raw,finish_raw,ephemeral,sender,receiver_key,
                  header,header_pin,binding):
    receiver = exchange._private(receiver_key)
    context = None
    def derive(state):
        nonlocal context
        for key in (sender,receiver):
            if (not isinstance(key,Ed25519PublicKey)
                    or state["active"].get(public_id(key)) != public_raw(key).hex()):
                raise EvidenceRejected("device not currently admitted")
        transfer._args(args)
        s = args["trust"]["source"]
        roles = (args["reviewers"],args["witnesses"],args["exporters"],args["recipients"],
                 args["trust"]["auditors"],args["trust"]["custodians"],
                 s["registry"]["governors"],s["witnesses"],s["publishers"])
        if set(governors) & set().union(*(set(role) for role in roles)):
            raise EvidenceRejected("registry governors overlap evidence roles")
        session = exchange.finish_receiver(args,offer_raw,answer_raw,finish_raw,
                                           ephemeral,sender,receiver_key)
        context = dict(session=session,args=args,sender=sender,receiver=receiver,
                       header=header,header_pin=header_pin,binding=binding)
        exchange._receiver(context)
        return {"sender":session.sender,"receiver":session.receiver,"intent":session.intent,
                "transcript":session.transcript,"header_digest":header_pin,
                "offer_digest":digest(offer_raw),"answer_digest":digest(answer_raw),
                "finish_digest":digest(finish_raw),"binding_digest":digest(binding)}
    result = append_fn(path,registry_id,governors,keys,prior_head,prior_count,nonce,
                       "RESERVE_SESSION",derive)
    return {**result,"context":context,"reservation_digest":result["head"]}


def _gate(con,registry_id,governors,head,count,context):
    params = exchange._receiver(context)
    state = _replay(con,registry_id,registry._policy(registry_id,governors),head,count)
    session = context["session"]
    t = session.transcript
    record = state["sessions"].get(t)
    if (t not in state.get("reservations",set()) or record is None
            or any(record[k] != v for k,v in
                   {"sender":session.sender,"receiver":session.receiver,"intent":session.intent,
                    "header_digest":context["header_pin"],"binding_digest":digest(context["binding"])}.items())
            or state["active"].get(session.sender) != public_raw(context["sender"]).hex()
            or state["active"].get(session.receiver) != public_raw(context["receiver"]).hex()):
        raise EvidenceRejected("active reserved device session required")
    doc = transfer._header(params["header"],params["header_pin"],params["args"])
    return t,params,doc,transfer._cipher(params["secret"],doc,params["header_pin"])


def _complete(con,t):
    row = con.execute("SELECT receipt FROM reserved_completion WHERE transcript=?",(t,)).fetchone()
    if row is not None and type(row[0]) is not bytes:
        raise EvidenceRejected("invalid reserved completion")
    return None if row is None else row[0]


def _scan(con,t,doc,pin,cipher,assemble=False):
    present,parts = set(),[]
    for index,raw in con.execute("SELECT segment_index,ciphertext FROM reserved_segments "
                                 "WHERE transcript=? ORDER BY segment_index",(t,)):
        plain = transfer._decrypt(cipher,doc,pin,index,raw)
        present.add(index)
        if assemble:
            parts.append(plain)
    missing = tuple(i for i in range(doc["segments"]) if i not in present)
    if not assemble:
        return missing
    if missing:
        raise EvidenceRejected("reserved transfer incomplete")
    raw = b"".join(parts)
    if len(raw) != doc["size"] or digest(raw) != doc["bundle_digest"]:
        raise EvidenceRejected("reserved bundle digest mismatch")
    return raw


def accept(path,registry_id,governors,head,count,context,index,ciphertext):
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            t,params,doc,cipher = _gate(con,registry_id,governors,head,count,context)
            transfer._decrypt(cipher,doc,params["header_pin"],index,ciphertext)
            if _complete(con,t) is not None:
                raise EvidenceRejected("reserved transfer completed")
            row = con.execute("SELECT ciphertext FROM reserved_segments "
                              "WHERE transcript=? AND segment_index=?",(t,index)).fetchone()
            if row is None:
                con.execute("INSERT INTO reserved_segments VALUES (?,?,?)",(t,index,ciphertext))
                status = "RESERVED_SEGMENT_COMMITTED"
            elif row == (ciphertext,):
                status = "IDENTICAL_RESERVED_SEGMENT"
            else:
                raise EvidenceRejected("conflicting reserved segment")
            _schema(con)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic reserved segment denied") from exc
    return {"status":status,"index":index,"decision":"HOLD","authorization":"DENY"}


def progress(path,registry_id,governors,head,count,context):
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            t,params,doc,cipher = _gate(con,registry_id,governors,head,count,context)
            missing = _scan(con,t,doc,params["header_pin"],cipher)
            stored = _complete(con,t) is not None
            if stored and missing:
                raise EvidenceRejected("completed reserved transfer missing segments")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("reserved progress unavailable") from exc
    return {"missing":missing,"received":doc["segments"]-len(missing),
            "completion_record_present":stored,"decision":"HOLD","authorization":"DENY"}


def finalize(path,registry_id,governors,head,count,context,keys,receipt_nonce):
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            t,params,doc,cipher = _gate(con,registry_id,governors,head,count,context)
            bundle._signers(keys,params["args"]["recipients"])
            if _complete(con,t) is not None:
                raise EvidenceRejected("reserved transfer completed")
            raw = _scan(con,t,doc,params["header_pin"],cipher,True)
            verified = bundle.verify(raw=raw,**params["args"])
            body = transfer._receipt_body(doc,params["header_pin"],verified,receipt_nonce)
            receipt = bundle._signed(body,keys)
            con.execute("INSERT INTO reserved_completion VALUES (?,?)",(t,receipt))
            _schema(con)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic reserved completion denied") from exc
    return {"status":"LOCAL_RESERVED_TRANSFER_COMPLETED_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_digest":digest(receipt),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def inspect_receipt(path,registry_id,governors,head,count,context,receipt_pin,receipt_nonce):
    check_hex(receipt_pin)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            t,params,doc,cipher = _gate(con,registry_id,governors,head,count,context)
            receipt = _complete(con,t)
            if receipt is None or digest(receipt) != receipt_pin:
                raise EvidenceRejected("reserved receipt not independently pinned")
            raw = _scan(con,t,doc,params["header_pin"],cipher,True)
            verified = bundle.verify(raw=raw,**params["args"])
            body = transfer._receipt_body(doc,params["header_pin"],verified,receipt_nonce)
            signed = strictly_parse(receipt,transfer.RECEIPT_FIELDS)
            if serialize({k:v for k,v in signed.items() if k != "signatures"}) != serialize(body):
                raise EvidenceRejected("reserved receipt binding mismatch")
            bundle._verify_signature(receipt,signed,params["args"]["recipients"])
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("reserved receipt inspection unavailable") from exc
    return {**body,"status":"VERIFIED_RESERVED_TRANSFER_AT_PINNED_STATE",
            "receipt_digest":receipt_pin,"quarantine":True}
