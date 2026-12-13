"""v18.2 signed device trust and consumed-session registry.

Independent head/count pins and two trusted registry governors required.
Historical entries attest actual admission checks, not secret retention.
No release, physical pairing, external pin publication or legacy API lock.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, public_raw, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_device_exchange_v181 as exchange

bundle = exchange.bundle
durable = bundle.ledger.vault.durable
VERSION = "PALACO-BT-CI-DEVICE-REGISTRY-V1"
MAX_EVENTS = 1024
FIELDS = {"version","registry_id","governor_ids","sequence","previous_digest",
          "nonce","action","evidence","decision","authorization","signatures"}
DEVICE_FIELDS = {"device_id","public_key"}
SESSION_FIELDS = {"sender","receiver","intent","transcript","header_digest",
                  "offer_digest","answer_digest","finish_digest","binding_digest"}
SCHEMA = """CREATE TABLE device_events (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 event_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _policy(registry_id, governors):
    check_hex(registry_id)
    return bundle._roster(governors)


def _anchor(head,count):
    check_hex(head)
    if (type(count) is not int or not 0 <= count <= MAX_EVENTS
            or (head == ZERO) != (count == 0)):
        raise EvidenceRejected("invalid independent device registry anchor")


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("device registry destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path,isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _body(registry_id,governors,sequence,previous,nonce,action,evidence):
    _anchor(previous,sequence-1 if type(sequence) is int else None)
    if not 1 <= sequence <= MAX_EVENTS:
        raise EvidenceRejected("device registry capacity exceeded")
    check_hex(nonce)
    if type(action) is not str or action not in ("ADMIT","REVOKE","CONSUME_SESSION"):
        raise EvidenceRejected("invalid device registry action")
    expected = SESSION_FIELDS if action == "CONSUME_SESSION" else DEVICE_FIELDS
    if type(evidence) is not dict or set(evidence) != expected:
        raise EvidenceRejected("invalid device evidence")
    for value in evidence.values():
        check_hex(value)
    if action != "CONSUME_SESSION":
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(evidence["public_key"]))
        if public_id(key) != evidence["device_id"] or evidence["device_id"] in governors:
            raise EvidenceRejected("invalid device identity or governor overlap")
    elif evidence["sender"] == evidence["receiver"]:
        raise EvidenceRejected("distinct devices required")
    return {"version":VERSION,"registry_id":registry_id,"governor_ids":sorted(governors),
            "sequence":sequence,"previous_digest":previous,"nonce":nonce,
            "action":action,"evidence":evidence,"decision":"HOLD","authorization":"DENY"}


def _apply(state,body):
    e,action = body["evidence"],body["action"]
    if action == "ADMIT":
        if e["device_id"] in state["active"] or e["device_id"] in state["revoked"]:
            raise EvidenceRejected("device already seen or permanently revoked")
        state["active"][e["device_id"]] = e["public_key"]
    elif action == "REVOKE":
        if state["active"].get(e["device_id"]) != e["public_key"]:
            raise EvidenceRejected("device is not actively admitted")
        del state["active"][e["device_id"]]
        state["revoked"].add(e["device_id"])
    else:
        if e["sender"] not in state["active"] or e["receiver"] not in state["active"]:
            raise EvidenceRejected("session device not currently admitted")
        if (e["transcript"] in state["sessions"] or e["header_digest"] in state["headers"]
                or e["offer_digest"] in state["offers"]):
            raise EvidenceRejected("session, header or offer already consumed")
        state["sessions"][e["transcript"]] = dict(e)
        state["headers"].add(e["header_digest"])
        state["offers"].add(e["offer_digest"])


def _replay(con,registry_id,governors,head,count):
    _anchor(head,count)
    schema = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if schema != [("table","device_events",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected device registry schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > durable.MAX_DB):
        raise EvidenceRejected("device registry oversized")
    return _read_events(con,registry_id,governors,head,count,_body,_apply)


def _read_events(con,registry_id,governors,head,count,body_fn,apply_fn):
    _anchor(head,count)
    rows = con.execute("SELECT sequence,event_digest,nonce,payload FROM device_events "
                       "ORDER BY sequence LIMIT ?",(MAX_EVENTS+1,)).fetchall()
    if len(rows) != count:
        raise EvidenceRejected("device registry history count mismatch")
    state = {"active":{},"revoked":set(),"sessions":{},"headers":set(),"offers":set()}
    previous,nonces = ZERO,set()
    for seq,(number,pin,nonce,raw) in enumerate(rows,1):
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise EvidenceRejected("invalid device event bytes")
        doc = strictly_parse(raw,FIELDS)
        body = body_fn(registry_id,governors,seq,previous,doc["nonce"],doc["action"],doc["evidence"])
        if (serialize({k:v for k,v in doc.items() if k != "signatures"}) != serialize(body)
                or number != seq or digest(raw) != pin or nonce != body["nonce"] or nonce in nonces):
            raise EvidenceRejected("device registry index or binding mismatch")
        bundle._verify_signature(raw,doc,governors)
        apply_fn(state,body)
        previous = pin
        nonces.add(nonce)
    if previous != head:
        raise EvidenceRejected("device registry rollback or split history")
    return state


def inspect(path,registry_id,governors,head,count):
    governors = _policy(registry_id,governors)
    try:
        with closing(durable._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _replay(con,registry_id,governors,head,count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("device registry inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_DEVICE_REGISTRY","head":head,"count":count,
            "active":dict(state["active"]),"revoked":sorted(state["revoked"]),
            "consumed_sessions":len(state["sessions"]),"decision":"HOLD","authorization":"DENY"}


def _append(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,derive):
    governors = _policy(registry_id,governors)
    bundle._signers(keys,governors)
    _anchor(prior_head,prior_count)
    try:
        with closing(durable._connect(path,False)) as con:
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
        raise EvidenceRejected("atomic device registry registration denied") from exc
    return {"status":"LOCAL_DEVICE_EVENT_REQUIRES_INDEPENDENT_PIN","head":pin,
            "count":prior_count+1,"record":raw,"decision":"HOLD","authorization":"DENY"}


def device_event(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,device):
    if action not in ("ADMIT","REVOKE") or not isinstance(device,Ed25519PublicKey):
        raise EvidenceRejected("device admission or revocation required")
    evidence = {"device_id":public_id(device),"public_key":public_raw(device).hex()}
    return _append(path,registry_id,governors,keys,prior_head,prior_count,nonce,action,
                   lambda state:evidence)


def register_session(path,registry_id,governors,keys,prior_head,prior_count,nonce,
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
        s = args["trust"]["source"]
        roles = (args["reviewers"],args["witnesses"],args["exporters"],args["recipients"],
                 args["trust"]["auditors"],args["trust"]["custodians"],
                 s["registry"]["governors"],s["witnesses"],s["publishers"])
        if set(governors) & set().union(*(set(role) for role in roles)):
            raise EvidenceRejected("device registry governors overlap evidence roles")
        session = exchange.finish_receiver(args,offer_raw,answer_raw,finish_raw,
                                           ephemeral,sender,receiver_key)
        context = dict(session=session,args=args,sender=sender,receiver=receiver,
                       header=header,header_pin=header_pin,binding=binding)
        exchange._receiver(context)
        return {"sender":session.sender,"receiver":session.receiver,"intent":session.intent,
                "transcript":session.transcript,"header_digest":header_pin,
                "offer_digest":digest(offer_raw),"answer_digest":digest(answer_raw),
                "finish_digest":digest(finish_raw),"binding_digest":digest(binding)}
    result = _append(path,registry_id,governors,keys,prior_head,prior_count,nonce,
                     "CONSUME_SESSION",derive)
    return {**result,"context":context}


def check_registered(path,registry_id,governors,head,count,context):
    """Read-only admission check at a supplied pinned state, not a capability."""
    governors = _policy(registry_id,governors)
    exchange._receiver(context)
    session = context["session"]
    try:
        with closing(durable._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _replay(con,registry_id,governors,head,count)
            record = state["sessions"].get(session.transcript)
            if (record is None or any(record[k] != v for k,v in
                    {"sender":session.sender,"receiver":session.receiver,"intent":session.intent,
                     "header_digest":context["header_pin"],"binding_digest":digest(context["binding"])}.items())
                    or session.sender not in state["active"] or session.receiver not in state["active"]):
                raise EvidenceRejected("session absent, conflicting or device revoked")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("registered session inspection unavailable") from exc
    return {"status":"VERIFIED_REGISTERED_SESSION_AT_PINNED_STATE",
            "transcript":session.transcript,"head":head,"decision":"HOLD","authorization":"DENY"}
