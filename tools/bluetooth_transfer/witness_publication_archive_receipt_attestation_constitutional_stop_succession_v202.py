"""v20.2 pinned emergency witness succession and permanent stop continuity.

Both outgoing and incoming quorums sign every transition. Historical
stop receipts keep their original verification keys. No unfreeze,
external network service, or globally enforced legacy API freeze.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,public_id,public_raw,serialize,strictly_parse
from witness_handoff_lineage_v79 import ZERO,digest
import witness_publication_archive_receipt_attestation_constitutional_stop_publication_v201 as publication

safety = publication.safety
runtime = publication.runtime
admission = publication.admission
segments = publication.segments
bundle = publication.bundle
anchors = publication.anchors
VERSION = "PALACO-BT-CI-EMERGENCY-WITNESS-SUCCESSION-V1"
MAX_TRANSITIONS = 128
FIELDS = {"version","context_digest","sequence","previous_digest","previous_ids",
          "new_keys","phase","quarantine","decision","authorization","signatures"}
SCHEMA = """CREATE TABLE witness_successions (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 transition_digest TEXT NOT NULL UNIQUE,
 outgoing BLOB NOT NULL,
 incoming BLOB NOT NULL
);"""
POLICY = {"external","path","source","auditors","publishers","publication_id",
          "migration_pin","genesis","roster_id"}


def initialize(path):
    if (not isinstance(path,Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("witness succession destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(SCHEMA)
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("witness succession initialization denied") from exc


def _anchor(head,count):
    admission._anchor(head,count)
    if count>MAX_TRANSITIONS:
        raise EvidenceRejected("witness succession capacity exceeded")


def _publication(policy,witnesses):
    return {k:policy[k] for k in ("external","path","source","auditors","publishers",
                                   "publication_id","migration_pin")} | {"witnesses":witnesses}


def _validate_roster(policy,witnesses):
    a = _publication(policy,witnesses)
    a.pop("migration_pin")
    return publication._policy(**a)


def _policy(path,policy):
    if type(policy) is not dict or set(policy)!=POLICY:
        raise EvidenceRejected("exact independently trusted succession policy required")
    for other in (policy["external"],policy["path"],policy["source"]["path"],policy["source"]["local"]):
        admission.transport.dossier.master.publication._separate(path,other)
    for k in ("migration_pin","roster_id"):
        check_hex(policy[k])
        if policy[k]==ZERO:
            raise EvidenceRejected("nonzero independent succession identity required")
    stop_policy,_,pc = _validate_roster(policy,policy["genesis"])
    genesis = stop_policy[1]
    context = digest(serialize({"version":VERSION,"genesis_context":pc,
                               "migration_digest":policy["migration_pin"],
                               "roster_id":policy["roster_id"],"genesis":sorted(genesis)}))
    return genesis,context


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows!=[("table","witness_successions",SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected witness succession schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0]!="delete":
        raise EvidenceRejected("unexpected succession journal")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0]>4*1024*1024):
        raise EvidenceRejected("witness succession store oversized")


def _keys(roster):
    return {k:public_raw(v).hex() for k,v in sorted(roster.items())}


def _decode_keys(raw):
    if type(raw) is not dict or len(raw)!=2:
        raise EvidenceRejected("exact incoming witness quorum required")
    result = {}
    for identity,key in raw.items():
        check_hex(identity)
        check_hex(key)
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
        except ValueError as exc:
            raise EvidenceRejected("invalid incoming witness public key") from exc
        if public_id(pub)!=identity:
            raise EvidenceRejected("incoming witness identity mismatch")
        result[identity] = pub
    return bundle._roster(result)


def _body(context,seq,previous,old,new,phase):
    _anchor(previous,seq-1)
    if not 1<=seq<=MAX_TRANSITIONS or phase not in ("OUTGOING","INCOMING"):
        raise EvidenceRejected("invalid witness succession transition")
    return {"version":VERSION,"context_digest":context,"sequence":seq,
            "previous_digest":previous,"previous_ids":sorted(old),
            "new_keys":_keys(new),"phase":phase,"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _pin(outgoing,incoming):
    return digest(serialize({"outgoing":digest(outgoing),"incoming":digest(incoming)}))


def _replay(con,policy,genesis,context,head,count):
    _anchor(head,count)
    _schema(con)
    history = [genesis]
    used = set(genesis)
    previous,seen = ZERO,0
    for seq,(number,pin,outgoing,incoming) in enumerate(con.execute(
            "SELECT sequence,transition_digest,outgoing,incoming FROM witness_successions "
            "ORDER BY sequence LIMIT ?",(MAX_TRANSITIONS+1,)),1):
        if seq>count or seq!=number:
            raise EvidenceRejected("witness succession sequence mismatch")
        if any(type(x) is not bytes or not 0<len(x)<=8192 for x in (outgoing,incoming)):
            raise EvidenceRejected("invalid succession document")
        old = history[-1]
        doc = anchors._read(outgoing,digest(outgoing),FIELDS,old)
        new = _decode_keys(doc["new_keys"])
        _validate_roster(policy,new)
        if used&set(new):
            raise EvidenceRejected("historical emergency witness key cannot be reused")
        anchors._equal(doc,_body(context,seq,previous,old,new,"OUTGOING"))
        accepted = anchors._read(incoming,digest(incoming),FIELDS,new)
        anchors._equal(accepted,_body(context,seq,previous,old,new,"INCOMING"))
        if _pin(outgoing,incoming)!=pin:
            raise EvidenceRejected("succession transition digest mismatch")
        history.append(new)
        used.update(new)
        previous,seen = pin,seq
    if seen!=count or previous!=head:
        raise EvidenceRejected("witness succession rollback or fork")
    return history


@contextmanager
def _locked(path,policy,head,count,write=False):
    genesis,context = _policy(path,policy)
    try:
        with closing(segments._connect(path,not write)) as con:
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            history = _replay(con,policy,genesis,context,head,count)
            yield con,genesis,context,history
            if con.in_transaction:
                con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("witness succession transaction denied") from exc


def _historical(raw,history):
    if type(raw) is not bytes or not 0<len(raw)<=8192:
        raise EvidenceRejected("invalid historical stop document")
    doc = strictly_parse(raw,safety.FIELDS)
    for generation,roster in enumerate(history):
        if doc["witness_ids"]==sorted(roster):
            return generation,roster
    raise EvidenceRejected("stop witness quorum absent from anchored succession")


@contextmanager
def _stop_state(policy,history,receipt_pin):
    """Hold the external stop snapshot; choose only an anchored historical roster."""
    args = _publication(policy,history[-1])
    args.pop("migration_pin")
    with publication._locked(**args,write=False) as data:
        con,_,_,_ = data
        publication._schema(con)
        rows = con.execute("SELECT stop FROM stop_publication LIMIT 2").fetchall()
        generation,roster = len(history)-1,history[-1]
        if rows:
            if len(rows)!=1:
                raise EvidenceRejected("multiple published stops")
            generation,roster = _historical(rows[0][0],history)
        stop_policy,p,pc = _validate_roster(policy,roster)
        result = publication._replay(con,stop_policy,p,pc,policy["migration_pin"],receipt_pin)
        yield result,generation,roster


def inspect(path,policy,head,count,receipt_pin):
    with _locked(path,policy,head,count) as data:
        history = data[3]
        with _stop_state(policy,history,receipt_pin) as (stop,generation,_):
            return {"status":"VERIFIED_HISTORICAL_WITNESS_SUCCESSION","head":head,"count":count,
                    "current_witness_ids":sorted(history[-1]),
                    "retired_witness_ids":sorted(k for r in history[:-1] for k in r),
                    "stopped":stop is not None,"stop_generation":generation if stop else None,
                    "stop_pin":stop["stop_pin"] if stop else ZERO,
                    "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def rotate(path,policy,head,count,receipt_pin,runtime_head,old_keys,new_keys,new_witnesses):
    """Only a verified running state or a matching published stop may rotate."""
    with _locked(path,policy,head,count,True) as data:
        con,genesis,context,history = data
        old = history[-1]
        new = _validate_roster(policy,new_witnesses)[0][1]
        if set(new)&{k for roster in history for k in roster}:
            raise EvidenceRejected("historical emergency witness key cannot be reused")
        bundle._signers(old_keys,old)
        bundle._signers(new_keys,new)
        with _stop_state(policy,history,receipt_pin) as (stop,_,roster):
            local_policy = _validate_roster(policy,roster)[0]
            source = policy["source"]
            with closing(segments._connect(source["local"],True)) as local:
                local.execute("BEGIN")
                # An unpublished local stop prevents rotation. Publish it first.
                safety._read(local,local_policy,source["head"],source["count"],
                             policy["migration_pin"],runtime_head,stop["stop_pin"] if stop else ZERO)
                if stop and (stop["event_head"]!=source["head"] or stop["event_count"]!=source["count"]
                             or stop["runtime_head"]!=runtime_head):
                    raise EvidenceRejected("published stop conflicts with local state")
                seq = count+1
                outgoing = bundle._signed(_body(context,seq,head,old,new,"OUTGOING"),old_keys)
                incoming = bundle._signed(_body(context,seq,head,old,new,"INCOMING"),new_keys)
                pin = _pin(outgoing,incoming)
                con.execute("INSERT INTO witness_successions VALUES (?,?,?,?)",(seq,pin,outgoing,incoming))
                _replay(con,policy,genesis,context,pin,seq)
                # Retain exact stop/local snapshots through the roster commit.
                con.execute("COMMIT")
                local.execute("COMMIT")
    return {"head":pin,"count":seq,"outgoing":outgoing,"incoming":incoming,
            "stopped":stop is not None,"current_witness_ids":sorted(new),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def emergency_stop(path,policy,head,count,receipt_pin,runtime_head,keys,reason_digest):
    with _locked(path,policy,head,count) as data:
        history = data[3]
        with _stop_state(policy,history,receipt_pin) as (stop,_,_):
            if stop is not None:
                raise EvidenceRejected("published emergency stop is permanent")
            args = _publication(policy,history[-1])
            for k in ("external","publishers","publication_id"):
                args.pop(k)
            return safety.emergency_stop(**args,runtime_head=runtime_head,keys=keys,
                                         reason_digest=reason_digest)


def publish_stop(path,policy,head,count,runtime_head,stop_pin,keys):
    with _locked(path,policy,head,count) as data:
        # Rotation cannot pass an unpublished stop in the new API.
        return publication.publish(**_publication(policy,data[3][-1]),
                                   runtime_head=runtime_head,stop_pin=stop_pin,keys=keys)


def dispatch(path,policy,head,count,receipt_pin,runtime_head,conflict_head,conflict_count,
             operation,parameters):
    with _locked(path,policy,head,count) as data:
        history = data[3]
        with _stop_state(policy,history,receipt_pin) as (stop,_,_):
            if stop is not None:
                raise EvidenceRejected("historical published emergency stop blocks runtime")
            return publication.dispatch(**_publication(policy,history[-1]),receipt_pin=receipt_pin,
                runtime_head=runtime_head,conflict_head=conflict_head,conflict_count=conflict_count,
                operation=operation,parameters=parameters)
