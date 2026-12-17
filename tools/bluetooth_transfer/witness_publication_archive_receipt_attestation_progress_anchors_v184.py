"""v18.4 independent migration and transfer progress testimony.

Pins and progress manifests must be independently retained. Observational
checkpoint layer; v18.3 writers are not replaced. HOLD/DENY only.
"""
from __future__ import annotations

from contextlib import closing
import json
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_admission_gate_v183 as gate

registry = gate.registry
transfer = gate.transfer
bundle = gate.bundle
MIGRATION = "PALACO-BT-CI-ADMISSION-MIGRATION-PROOF-V1"
PROGRESS = "PALACO-BT-CI-TRANSFER-PROGRESS-CHECKPOINT-V1"
M_FIELDS = {"version","registry_id","governor_ids","witness_ids","head","count",
            "legacy_schema","integrated_schema","decision","authorization","signatures"}
P_FIELDS = {"version","migration_digest","head","count","transcript","header_digest",
            "sequence","previous_digest","manifest_digest","received","receipt_digest",
            "active","witness_ids","decision","authorization","signatures"}
MAX_MANIFEST = 8*1024*1024
MAX_CHECKPOINTS = 1024
MAX_SEGMENTS = bundle.MAX_BUNDLE//transfer.MIN_SEGMENT
LEGACY_SCHEMA = digest(serialize([registry.SCHEMA]))
INTEGRATED_SCHEMA = digest(serialize([registry.SCHEMA,gate.SEGMENTS,gate.COMPLETION]))


def _policy(registry_id,governors,witnesses):
    g = registry._policy(registry_id,governors)
    w = bundle._roster(witnesses)
    if set(g) & set(w):
        raise EvidenceRejected("migration witnesses overlap governors")
    return g,w


def _read(raw,pin,fields,witnesses):
    check_hex(pin)
    if type(raw) is not bytes or not 0 < len(raw) <= 8192 or digest(raw) != pin:
        raise EvidenceRejected("independent checkpoint pin mismatch")
    doc = strictly_parse(raw,fields)
    bundle._verify_signature(raw,doc,witnesses)
    return doc


def _equal(doc,body):
    if serialize({k:v for k,v in doc.items() if k != "signatures"}) != serialize(body):
        raise EvidenceRejected("checkpoint context mismatch")


def _migration_body(registry_id,governors,witnesses,head,count):
    registry._anchor(head,count)
    return {"version":MIGRATION,"registry_id":registry_id,"governor_ids":sorted(governors),
            "witness_ids":sorted(witnesses),"head":head,"count":count,
            "legacy_schema":LEGACY_SCHEMA,"integrated_schema":INTEGRATED_SCHEMA,
            "decision":"HOLD","authorization":"DENY"}


def _prefix(con,head,count,old_head,old_count):
    registry._anchor(old_head,old_count)
    if old_count > count:
        raise EvidenceRejected("registry rolled back")
    if old_count:
        row = con.execute("SELECT event_digest FROM device_events WHERE sequence=?",(old_count,)).fetchone()
        if row != (old_head,):
            raise EvidenceRejected("historical registry prefix replaced")
    elif old_head != ZERO:
        raise EvidenceRejected("invalid genesis prefix")
    if old_count == count and old_head != head:
        raise EvidenceRejected("registry head conflict")


def migrate(path,registry_id,governors,witnesses,keys,head,count):
    """Sign the actual migration under the same writer transaction."""
    g,w = _policy(registry_id,governors,witnesses)
    bundle._signers(keys,w)
    body = _migration_body(registry_id,g,w,head,count)
    try:
        with closing(transfer._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            state = registry._replay(con,registry_id,g,head,count)
            if set(w) & (set(state["active"]) | state["revoked"]):
                raise EvidenceRejected("migration witness overlaps historical device")
            con.execute(gate.SEGMENTS)
            con.execute(gate.COMPLETION)
            gate._replay(con,registry_id,g,head,count)
            raw = bundle._signed(body,keys)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("signed migration failed") from exc
    return {"status":"LOCAL_SIGNED_MIGRATION_REQUIRES_INDEPENDENT_PIN",
            "proof":raw,"proof_digest":digest(raw),"head":head,"count":count,
            "decision":"HOLD","authorization":"DENY"}


def _migration(con,registry_id,g,w,head,count,proof,proof_pin):
    state = gate._replay(con,registry_id,g,head,count)
    doc = _read(proof,proof_pin,M_FIELDS,w)
    _equal(doc,_migration_body(registry_id,g,w,doc["head"],doc["count"]))
    _prefix(con,head,count,doc["head"],doc["count"])
    if set(w) & (set(state["active"]) | state["revoked"]):
        raise EvidenceRejected("progress witness overlaps historical device")
    return state


def inspect_migration(path,registry_id,governors,witnesses,head,count,proof,proof_pin):
    g,w = _policy(registry_id,governors,witnesses)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            _migration(con,registry_id,g,w,head,count,proof,proof_pin)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("migration inspection unavailable") from exc
    return {"status":"VERIFIED_PINNED_MIGRATION_PROOF","proof_digest":proof_pin,
            "decision":"HOLD","authorization":"DENY"}


def _session(state,context,w):
    params = gate.exchange._receiver(context)
    session = context["session"]
    t = session.transcript
    record = state["sessions"].get(t)
    if (t not in state.get("reservations",set()) or record is None
            or any(record[k] != v for k,v in {"sender":session.sender,"receiver":session.receiver,
                 "intent":session.intent,"header_digest":context["header_pin"],
                 "binding_digest":digest(context["binding"])}.items())):
        raise EvidenceRejected("historical reservation binding mismatch")
    args = params["args"]
    s = args["trust"]["source"]
    roles = (args["reviewers"],args["witnesses"],args["exporters"],args["recipients"],
             args["trust"]["auditors"],args["trust"]["custodians"],
             s["registry"]["governors"],s["witnesses"],s["publishers"])
    if set(w) & set().union(*(set(role) for role in roles)):
        raise EvidenceRejected("progress witnesses overlap evidence roles")
    active = session.sender in state["active"] and session.receiver in state["active"]
    doc = transfer._header(params["header"],params["header_pin"],args)
    cipher = transfer._cipher(params["secret"],doc,params["header_pin"])
    return t,params,doc,cipher,active


def _manifest(con,t,params,doc,cipher):
    rows = []
    for index,raw in con.execute("SELECT segment_index,ciphertext FROM reserved_segments "
                                 "WHERE transcript=? ORDER BY segment_index",(t,)):
        transfer._decrypt(cipher,doc,params["header_pin"],index,raw)
        rows.append([index,digest(raw)])
    receipt = gate._complete(con,t)
    if receipt is not None and len(rows) != doc["segments"]:
        raise EvidenceRejected("completed receipt missing ciphertext")
    return rows,receipt


def _parse_manifest(raw,doc):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_MANIFEST:
        raise EvidenceRejected("invalid progress manifest size")
    try:
        rows = json.loads(raw.decode("utf-8"))
    except (ValueError,UnicodeError) as exc:
        raise EvidenceRejected("invalid progress manifest JSON") from exc
    if type(rows) is not list or len(rows) > min(MAX_SEGMENTS,doc["segments"]) or serialize(rows) != raw:
        raise EvidenceRejected("noncanonical progress manifest")
    previous = -1
    for row in rows:
        if type(row) is not list or len(row) != 2:
            raise EvidenceRejected("invalid progress row")
        index,pin = row
        transfer._index(doc,index)
        check_hex(pin)
        if index <= previous:
            raise EvidenceRejected("duplicate or unordered progress row")
        previous = index
    return rows


def _body(proof_pin,head,count,t,params,sequence,previous,manifest,rows,receipt_pin,active,w):
    registry._anchor(head,count)
    check_hex(previous)
    check_hex(receipt_pin)
    if (type(sequence) is not int or not 1 <= sequence <= MAX_CHECKPOINTS
            or (previous == ZERO) != (sequence == 1) or type(active) is not bool):
        raise EvidenceRejected("invalid progress checkpoint sequence")
    return {"version":PROGRESS,"migration_digest":proof_pin,"head":head,"count":count,
            "transcript":t,"header_digest":params["header_pin"],"sequence":sequence,
            "previous_digest":previous,"manifest_digest":digest(manifest),"received":len(rows),
            "receipt_digest":receipt_pin,"active":active,"witness_ids":sorted(w),
            "decision":"HOLD","authorization":"DENY"}


def _prior(con,head,count,t,params,doc,w,proof_pin,checkpoint,checkpoint_pin,manifest,rows,receipt):
    signed = _read(checkpoint,checkpoint_pin,P_FIELDS,w)
    earlier = _parse_manifest(manifest,doc)
    _equal(signed,_body(proof_pin,signed["head"],signed["count"],t,params,
                         signed["sequence"],signed["previous_digest"],manifest,earlier,
                         signed["receipt_digest"],signed["active"],w))
    _prefix(con,head,count,signed["head"],signed["count"])
    current = dict(rows)
    if any(current.get(index) != pin for index,pin in earlier):
        raise EvidenceRejected("anchored segment removed or replaced")
    if signed["receipt_digest"] != ZERO and (receipt is None or digest(receipt) != signed["receipt_digest"]):
        raise EvidenceRejected("anchored completion removed or replaced")
    return signed


def _receipt(con,t,params,doc,cipher,receipt,nonce):
    raw = gate._scan(con,t,doc,params["header_pin"],cipher,True)
    verified = bundle.verify(raw=raw,**params["args"])
    signed = strictly_parse(receipt,transfer.RECEIPT_FIELDS)
    body = transfer._receipt_body(doc,params["header_pin"],verified,nonce)
    _equal(signed,body)
    bundle._verify_signature(receipt,signed,params["args"]["recipients"])
    return body


def checkpoint(path,registry_id,governors,witnesses,keys,head,count,proof,proof_pin,context,
               previous=None,receipt_nonce=None):
    """Sign a snapshot; previous is (raw checkpoint, independent pin, manifest)."""
    g,w = _policy(registry_id,governors,witnesses)
    bundle._signers(keys,w)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _migration(con,registry_id,g,w,head,count,proof,proof_pin)
            t,params,doc,cipher,active = _session(state,context,w)
            if not active:
                raise EvidenceRejected("new progress checkpoint requires active devices")
            rows,receipt = _manifest(con,t,params,doc,cipher)
            manifest = serialize(rows)
            _parse_manifest(manifest,doc)
            receipt_pin = ZERO if receipt is None else digest(receipt)
            if receipt is not None:
                _receipt(con,t,params,doc,cipher,receipt,receipt_nonce)
            sequence,prior_pin = 1,ZERO
            if previous is not None:
                if type(previous) is not tuple or len(previous) != 3:
                    raise EvidenceRejected("exact prior checkpoint required")
                prior = _prior(con,head,count,t,params,doc,w,proof_pin,*previous,rows,receipt)
                if (prior["head"],prior["received"],prior["receipt_digest"]) == (head,len(rows),receipt_pin):
                    raise EvidenceRejected("progress did not advance")
                sequence,prior_pin = prior["sequence"]+1,previous[1]
            body = _body(proof_pin,head,count,t,params,sequence,prior_pin,
                         manifest,rows,receipt_pin,active,w)
            raw = bundle._signed(body,keys)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("progress checkpoint unavailable") from exc
    return {"status":"SIGNED_PROGRESS_REQUIRES_INDEPENDENT_PIN","checkpoint":raw,
            "checkpoint_digest":digest(raw),"manifest":manifest,"received":len(rows),
            "decision":"HOLD","authorization":"DENY"}


def inspect(path,registry_id,governors,witnesses,head,count,proof,proof_pin,context,
            checkpoint,checkpoint_pin,manifest,receipt_nonce=None):
    """Verify anchored subset against current history, even after revocation."""
    g,w = _policy(registry_id,governors,witnesses)
    try:
        with closing(transfer._connect(path,True)) as con:
            con.execute("BEGIN")
            state = _migration(con,registry_id,g,w,head,count,proof,proof_pin)
            t,params,doc,cipher,active = _session(state,context,w)
            rows,receipt = _manifest(con,t,params,doc,cipher)
            prior = _prior(con,head,count,t,params,doc,w,proof_pin,
                           checkpoint,checkpoint_pin,manifest,rows,receipt)
            historical = prior["receipt_digest"] != ZERO
            if historical:
                if prior["active"] is not True:
                    raise EvidenceRejected("receipt not anchored during active session")
                _receipt(con,t,params,doc,cipher,receipt,receipt_nonce)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("progress inspection unavailable") from exc
    return {"status":"VERIFIED_HISTORICAL_RECEIPT" if historical else "VERIFIED_ANCHORED_PROGRESS",
            "checkpoint_digest":checkpoint_pin,"anchored_received":prior["received"],
            "current_received":len(rows),"currently_active":active,
            "receipt_digest":prior["receipt_digest"],"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}
