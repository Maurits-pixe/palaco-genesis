"""v17.3 atomic frozen legacy base and durable mixed succession ledger.

Schema migration and mixed append are separate SQLite transactions. Old
v17.1 APIs reject the migrated schema. No OS-level writer isolation,
external anchor publication or trust advancement. HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_endpoint_registry_v171 as durable
import witness_publication_archive_receipt_attestation_governor_succession_v172 as mixed

VERSION = "PALACO-BT-CI-MIXED-REGISTRY-CHECKPOINT-V1"
FIELDS = {"version", "registry_id", "base_checkpoint_digest", "generation",
          "head", "witness_ids", "decision", "authorization", "signatures"}
FREEZE = """CREATE TABLE mixed_freeze (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 base_checkpoint_digest TEXT NOT NULL,
 bridge_digest TEXT NOT NULL
);"""
SCHEMA = """CREATE TABLE mixed_events (
 generation INTEGER PRIMARY KEY CHECK(generation > 0),
 event_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _base(con, registry, approved):
    history = durable._read_history(con)
    state = mixed.endpoint.inspect(**registry, history=history,
                independent_generation=approved["generation"],
                independent_head=approved["head"])
    return state, history


def _bridge(registry, approved, base_pin):
    return mixed.bridge_digest(registry["registry_id"], base_pin,
                               approved["generation"], approved["head"])


def _frozen(con, registry, approved, base_pin):
    expected = sorted([("table", "endpoint_events", durable.SCHEMA.rstrip(";")),
                       ("table", "mixed_freeze", FREEZE.rstrip(";")),
                       ("table", "mixed_events", SCHEMA.rstrip(";"))])
    actual = con.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
    ).fetchall()
    if sorted(actual) != expected:
        raise EvidenceRejected("unexpected mixed registry schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected mixed journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > durable.MAX_DB):
        raise EvidenceRejected("mixed registry size limit exceeded")
    bridge = _bridge(registry, approved, base_pin)
    if con.execute("SELECT singleton,base_checkpoint_digest,bridge_digest "
                   "FROM mixed_freeze LIMIT 2").fetchall() != [(1, base_pin, bridge)]:
        raise EvidenceRejected("legacy freeze marker changed")
    state, history = _base(con, registry, approved)
    return state, history


def freeze(path, registry, base_checkpoint, base_pin, witnesses):
    """One-way protocol migration under the same writer lock as v17.1."""
    approved = durable.verify_checkpoint(registry, base_checkpoint, base_pin, witnesses)
    bridge = _bridge(registry, approved, base_pin)
    try:
        with closing(durable._connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            durable._replay(con, registry, approved)
            con.execute(FREEZE)
            con.execute(SCHEMA)
            con.execute("INSERT INTO mixed_freeze VALUES (1,?,?)", (base_pin, bridge))
            _frozen(con, registry, approved, base_pin)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic legacy freeze denied") from exc
    return {"status": "LOCAL_LEGACY_SCHEMA_FROZEN", "head": bridge,
            "generation": approved["generation"], "decision": "HOLD",
            "authorization": "DENY"}


def _event(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= mixed.endpoint.MAX_EVENT:
        raise EvidenceRejected("invalid mixed event bytes")
    try:
        return strictly_parse(raw, mixed.FIELDS)
    except EvidenceRejected:
        return strictly_parse(raw, mixed.endpoint.FIELDS)


def _extension(con, offset):
    rows = con.execute("SELECT generation,event_digest,nonce,payload FROM mixed_events "
                       "ORDER BY generation LIMIT ?", (mixed.endpoint.MAX_EVENTS + 1,)).fetchall()
    if len(rows) + offset > mixed.endpoint.MAX_EVENTS:
        raise EvidenceRejected("mixed registry capacity exceeded")
    history = []
    for expected, (generation, pin, nonce, raw) in enumerate(rows, offset + 1):
        if (type(generation) is not int or generation != expected
                or _event(raw)["nonce"] != nonce or digest(raw) != pin):
            raise EvidenceRejected("mixed registry index corrupted")
        history.append(raw)
    return tuple(history)


def _body(registry, base_pin, offset, generation, head, witnesses):
    for pin in (registry["registry_id"], base_pin, head):
        check_hex(pin)
    witnesses = mixed.endpoint._roster(witnesses)
    if type(generation) is not int or not offset <= generation <= mixed.endpoint.MAX_EVENTS:
        raise EvidenceRejected("invalid mixed checkpoint generation")
    return {"version": VERSION, "registry_id": registry["registry_id"],
            "base_checkpoint_digest": base_pin, "generation": generation, "head": head,
            "witness_ids": sorted(witnesses), "decision": "HOLD", "authorization": "DENY"}


def sign_checkpoint(path, registry, base_checkpoint, base_pin, witnesses,
                    extension, generation, head, keys):
    approved = durable.verify_checkpoint(registry, base_checkpoint, base_pin, witnesses)
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in keys)
            or {public_id(k.public_key()) for k in keys} != set(witnesses)):
        raise EvidenceRejected("exact base checkpoint witness quorum required")
    body = _body(registry, base_pin, approved["generation"], generation, head, witnesses)
    try:
        with closing(durable._connect(path, True)) as con:
            con.execute("BEGIN")
            state, history = _frozen(con, registry, approved, base_pin)
            stored = _extension(con, approved["generation"])
            if (type(extension) is not tuple or len(extension) not in
                    (len(stored), len(stored) + 1) or extension[:len(stored)] != stored):
                raise EvidenceRejected("checkpoint must preserve stored extension")
            mixed._inspect_snapshot(state, history, registry, base_pin, witnesses,
                                    extension, generation, head)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("checkpoint snapshot unavailable") from exc
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in keys}
    return serialize({**body, "signatures": signatures})


def _verify_checkpoint(registry, base_pin, offset, raw, pin, witnesses):
    check_hex(pin)
    if type(raw) is not bytes or not 0 < len(raw) <= mixed.endpoint.MAX_EVENT or digest(raw) != pin:
        raise EvidenceRejected("mixed checkpoint not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    body = _body(registry, base_pin, offset, doc["generation"], doc["head"], witnesses)
    if (serialize(doc) != raw or serialize({k: v for k, v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("mixed checkpoint binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(witnesses):
        raise EvidenceRejected("mixed checkpoint quorum incomplete")
    for identity, key in witnesses.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text signature")
            binary = base64.b64decode(encoded, validate=True)
            if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
                raise ValueError("noncanonical signature")
            key.verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid mixed checkpoint signature") from exc
    return body


def _replay(con, registry, approved, base_pin, witnesses, checkpoint):
    state, history = _frozen(con, registry, approved, base_pin)
    return mixed._inspect_snapshot(state, history, registry, base_pin, witnesses,
                 _extension(con, approved["generation"]), checkpoint["generation"],
                 checkpoint["head"])


def inspect(path, registry, base_checkpoint, base_pin, witnesses, checkpoint, pin):
    approved = durable.verify_checkpoint(registry, base_checkpoint, base_pin, witnesses)
    current = _verify_checkpoint(registry, base_pin, approved["generation"],
                                 checkpoint, pin, witnesses)
    try:
        with closing(durable._connect(path, True)) as con:
            con.execute("BEGIN")
            result = _replay(con, registry, approved, base_pin, witnesses, current)
            con.execute("COMMIT")
            return result
    except sqlite3.Error as exc:
        raise EvidenceRejected("mixed registry inspection unavailable") from exc


def append(path, registry, base_checkpoint, base_pin, witnesses,
           prior_checkpoint, prior_pin, next_checkpoint, next_pin, event, event_pin):
    approved = durable.verify_checkpoint(registry, base_checkpoint, base_pin, witnesses)
    offset = approved["generation"]
    prior = _verify_checkpoint(registry, base_pin, offset, prior_checkpoint, prior_pin, witnesses)
    following = _verify_checkpoint(registry, base_pin, offset, next_checkpoint, next_pin, witnesses)
    check_hex(event_pin)
    doc = _event(event)
    if (digest(event) != event_pin or following["head"] != event_pin
            or following["generation"] != prior["generation"] + 1):
        raise EvidenceRejected("not the exact next signed mixed generation")
    try:
        with closing(durable._connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con, registry, approved, base_pin, witnesses, prior)
            con.execute("INSERT INTO mixed_events VALUES (?,?,?,?)",
                        (following["generation"], event_pin, doc["nonce"], event))
            result = _replay(con, registry, approved, base_pin, witnesses, following)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic mixed append denied") from exc
    return {**result, "status": "LOCAL_MIXED_REGISTRY_REQUIRES_EXTERNAL_PIN",
            "checkpoint_digest": next_pin}
