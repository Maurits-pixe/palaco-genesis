"""v19.0 consolidated, read-only constitutional evidence checkpoint.

Five independently pinned stores, six history anchors, two separate
checkpoint witnesses. No authority, release or distributed commit.
"""
from __future__ import annotations

from contextlib import closing, ExitStack
from itertools import combinations
import sqlite3

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_recovery_publication_v189 as rp

recovery = rp.recovery
archive = rp.archive
publication = archive.publication
anchors = rp.anchors
bundle = rp.bundle
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-CHECKPOINT-V1"
MAX_SEQUENCE = 65536
STATE_FIELDS = {"source","incident_path","recovery_path","recovery_publication_path",
    "auditors","reviewers","recovery_publishers","recovery_publication_id",
    "archive_head","archive_count","recovery_head","recovery_count",
    "recovery_receipt_head","recovery_receipt_count"}
PAIRS = (("head","count"),("progress_head","progress_count"),("receipt_head","receipt_count"),
         ("archive_head","archive_count"),("recovery_head","recovery_count"),
         ("recovery_receipt_head","recovery_receipt_count"))
PIN_FIELDS = {k for pair in PAIRS for k in pair}
FIELDS = PIN_FIELDS | {"version","context_digest","sequence","previous_digest",
    "council_ids","quarantine","decision","authorization"}


def _policy(state,council):
    if type(state) is not dict or set(state) != STATE_FIELDS:
        raise EvidenceRejected("exact constitutional source context required")
    source = state["source"]
    if type(source) is not dict or set(source) != archive.SOURCE_FIELDS:
        raise EvidenceRejected("exact progress source context required")
    paths = (state["recovery_publication_path"],state["incident_path"],
             state["recovery_path"],source["path"],source["local"])
    for a,b in combinations(paths,2):
        publication._separate(a,b)
    policy = {k:source[k] for k in archive.POLICY}
    g,w,p,a,pc,_ = archive._policy(policy,state["auditors"])
    r,q,rc,qc = rp._policy(policy,a,state["reviewers"],state["recovery_publishers"],
                            state["recovery_publication_id"])
    c = bundle._roster(council)
    if set(c) & (set(g)|set(w)|set(p)|set(a)|set(r)|set(q)):
        raise EvidenceRejected("constitutional council overlaps prior roles")
    context = digest(serialize({"version":VERSION,"publication_context":pc,
                               "recovery_publication_context":qc,"council":sorted(c)}))
    return paths,policy,g,w,p,a,r,q,c,rc,qc,context


def _pins(state):
    source = state["source"]
    return {k:source[k] if k in archive.PINS else state[k] for k in PIN_FIELDS}


def _validate_pins(pins):
    archive.registry._anchor(pins["head"],pins["count"])
    for h,n in PAIRS[1:3]:
        archive.ledger._anchor(pins[h],pins[n])
    archive._anchor(pins["archive_head"],pins["archive_count"])
    for h,n in PAIRS[4:]:
        recovery._anchor(pins[h],pins[n])
    if (pins["archive_count"] == 0 or pins["recovery_count"] == 0
            or pins["progress_count"] != pins["receipt_count"]
            or pins["recovery_count"] != pins["recovery_receipt_count"]):
        raise EvidenceRejected("complete nonempty quarantine and publication coverage required")


def _heads(con,table,column):
    # All identifiers are internal fixed literals.
    return (ZERO,)+tuple(pin for (pin,) in con.execute(
        "SELECT "+column+" FROM "+table+" ORDER BY sequence"))


def _prefix(histories,pins):
    _validate_pins(pins)
    for (h,n),history in zip(PAIRS,histories):
        if pins[n] >= len(history) or history[pins[n]] != pins[h]:
            raise EvidenceRejected("constitutional historical anchor replaced or rolled back")


def _snapshot(state,council):
    paths,policy,g,w,p,a,r,q,c,rc,qc,context = _policy(state,council)
    pins = _pins(state)
    _validate_pins(pins)
    try:
        # Fixed lock order; first reads establish the separate snapshots.
        with ExitStack() as stack:
            cons = []
            for path,connect in zip(paths,(archive._connect,archive._connect,archive._connect,
                                          archive.transfer._connect,archive.transfer._connect)):
                con = stack.enter_context(closing(connect(path,True)))
                con.execute("BEGIN")
                # Establish each read snapshot, not merely a deferred BEGIN.
                con.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
                cons.append(con)
            ext,inc,rec,pub,local = cons
            records = recovery._incidents(inc,policy,a,r,pins["archive_head"],pins["archive_count"])
            for role in (q,c):
                recovery._incidents(inc,policy,a,role,pins["archive_head"],pins["archive_count"])
            latest = recovery._replay(rec,policy,a,r,rc,records,pins["recovery_head"],pins["recovery_count"])
            if latest is None or latest["archive_count"] != pins["archive_count"]:
                raise EvidenceRejected("latest recovery does not cover all incidents")
            for pin,raw,lb,eb in rec.execute(
                    "SELECT record_digest,payload,local_snapshot,publication_snapshot "
                    "FROM recovery_attestations ORDER BY sequence"):
                doc = anchors._read(raw,pin,recovery.FIELDS,r)
                for role in (q,c):
                    archive._compare(policy,role,{k:doc[k] for k in archive.PINS},lb,eb)
            published_recovery = rp._replay(ext,r,q,rc,qc,records,
                pins["recovery_receipt_head"],pins["recovery_receipt_count"])
            recovery_heads = _heads(rec,"recovery_attestations","record_digest")
            if published_recovery != recovery_heads[1:]:
                raise EvidenceRejected("recovery publication differs from local history")
            _,_,_,pc = publication._policy(**policy)
            published = publication._replay(pub,pc,policy["migration_pin"],w,p,
                                            pins["receipt_head"],pins["receipt_count"])
            actual = publication._local(local,policy["registry_id"],g,w,p,
                pins["head"],pins["count"],policy["migration_pin"],pins["progress_head"],pins["progress_count"])
            if actual != published:
                raise EvidenceRejected("current progress publication differs from local history")
            devices = archive.registry._read_events(local,policy["registry_id"],g,pins["head"],pins["count"],
                                                    archive.ledger.gate._body,archive.ledger.gate._apply)
            if (set(a)|set(r)|set(q)|set(c)) & (set(devices["active"])|devices["revoked"]):
                raise EvidenceRejected("historical device overlaps constitutional evidence role")
            histories = (_heads(local,"device_events","event_digest"),(ZERO,)+actual,
                         _heads(pub,"progress_publications","receipt_digest"),
                         _heads(inc,"incidents","record_digest"),recovery_heads,
                         _heads(ext,"recovery_publications","receipt_digest"))
            _prefix(histories,pins)
            # Current history must extend the last fully published recovery;
            # matching two current forks alone is insufficient.
            for (h,n),history in zip(PAIRS[:3],histories[:3]):
                if latest[n] >= len(history) or history[latest[n]] != latest[h]:
                    raise EvidenceRejected("current history breaks published recovery anchor")
            for con in reversed(cons):
                con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("constitutional read snapshot unavailable") from exc
    return pins,histories,c,context


def _body(pins,c,context,sequence,previous):
    _validate_pins(pins)
    check_hex(previous)
    if (type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE
            or (previous == ZERO) != (sequence == 1)):
        raise EvidenceRejected("invalid constitutional checkpoint sequence")
    return {"version":VERSION,"context_digest":context,**pins,"sequence":sequence,
            "previous_digest":previous,"council_ids":sorted(c),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _read(raw,pin,c,context):
    doc = anchors._read(raw,pin,FIELDS|{"signatures"},c)
    pins = {k:doc[k] for k in PIN_FIELDS}
    anchors._equal(doc,_body(pins,c,context,doc["sequence"],doc["previous_digest"]))
    return doc


def _successor(previous,pins,histories,c,context):
    if previous is None:
        return 1,ZERO
    if type(previous) is not tuple or len(previous) != 2:
        raise EvidenceRejected("exact previous independently pinned checkpoint required")
    raw,pin = previous
    old = _read(raw,pin,c,context)
    _prefix(histories,{k:old[k] for k in PIN_FIELDS})
    if all(pins[k] == old[k] for k in PIN_FIELDS):
        raise EvidenceRejected("constitutional state did not advance")
    return old["sequence"]+1,pin


def sign(state,council,keys,previous=None):
    pins,histories,c,context = _snapshot(state,council)
    bundle._signers(keys,c)
    seq,prior = _successor(previous,pins,histories,c,context)
    raw = bundle._signed(_body(pins,c,context,seq,prior),keys)
    return {"status":"LOCAL_CONSTITUTIONAL_CHECKPOINT_REQUIRES_INDEPENDENT_PIN",
            "checkpoint":raw,"checkpoint_digest":digest(raw),"sequence":seq,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect(state,council,checkpoint,checkpoint_pin,previous=None):
    pins,histories,c,context = _snapshot(state,council)
    seq,prior = _successor(previous,pins,histories,c,context)
    doc = _read(checkpoint,checkpoint_pin,c,context)
    anchors._equal(doc,_body(pins,c,context,seq,prior))
    return {"status":"VERIFIED_CONSTITUTIONAL_EVIDENCE_AT_PINNED_STATE",
            "checkpoint_digest":checkpoint_pin,"sequence":seq,"anchors":pins,
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}
