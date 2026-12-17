"""v17.1 durable endpoint trust registry with independently signed checkpoints.

Fixed v17.0 governor roster; checkpoint witnesses have separate keys.
Local append never advances independent custody. HOLD/DENY only.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_attestation_endpoint_succession_v170 import (
    inspect as replay, genesis_bytes, MAX_EVENTS, MAX_EVENT, FIELDS, _roster,
    transport_readback,
)

VERSION = "PALACO-BT-CI-ENDPOINT-REGISTRY-CHECKPOINT-V1"
CHECKPOINT_FIELDS = {"version", "registry_id", "genesis_pin", "generation",
                     "head", "witness_ids", "decision", "authorization", "signatures"}
MAX_DB = 16 * 1024 * 1024
SCHEMA = """CREATE TABLE endpoint_events (
 generation INTEGER PRIMARY KEY CHECK(generation > 0),
 event_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _checkpoint_body(registry, generation, head, witnesses):
    governors = _roster(registry["governors"])
    witnesses = _roster(witnesses)
    if set(governors).intersection(witnesses):
        raise EvidenceRejected("checkpoint witnesses overlap governors")
    for value in (registry["registry_id"], registry["genesis_pin"], head):
        check_hex(value)
    if (type(generation) is not int or not 0 <= generation <= MAX_EVENTS
            or (generation == 0) != (head == registry["genesis_pin"])):
        raise EvidenceRejected("invalid checkpoint generation")
    return {"version": VERSION, "registry_id": registry["registry_id"],
            "genesis_pin": registry["genesis_pin"], "generation": generation,
            "head": head, "witness_ids": sorted(witnesses),
            "decision": "HOLD", "authorization": "DENY"}


def _config(registry):
    if type(registry) is not dict or set(registry) != {
            "registry_id", "first", "second", "governors", "genesis_pin"}:
        raise EvidenceRejected("exact independently trusted genesis configuration required")
    if digest(genesis_bytes(registry["registry_id"], registry["first"],
                            registry["second"], registry["governors"])) != registry["genesis_pin"]:
        raise EvidenceRejected("genesis configuration pin mismatch")
    return registry


def sign_checkpoint(registry, history, generation, head, keys):
    """Sign only a fully replayed history; no external publication."""
    _config(registry)
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in keys)):
        raise EvidenceRejected("two checkpoint signing keys required")
    roster = {public_id(k.public_key()): k.public_key() for k in keys}
    body = _checkpoint_body(registry, generation, head, roster)
    replay(**registry, history=history, independent_generation=generation,
           independent_head=head)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in keys}
    return serialize({**body, "signatures": signatures})


def verify_checkpoint(registry, raw, pin, witnesses):
    _config(registry)
    check_hex(pin)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_EVENT or digest(raw) != pin:
        raise EvidenceRejected("checkpoint not independently pinned")
    doc = strictly_parse(raw, CHECKPOINT_FIELDS)
    body = _checkpoint_body(registry, doc["generation"], doc["head"], witnesses)
    if (serialize(doc) != raw or serialize({k: v for k, v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("checkpoint binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(witnesses):
        raise EvidenceRejected("checkpoint witness quorum incomplete")
    for identity, key in witnesses.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature type")
            binary = base64.b64decode(encoded, validate=True)
            if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
                raise ValueError("noncanonical signature")
            key.verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("checkpoint signature invalid") from exc
    return body


def initialize(path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("registry destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def _connect(path, read_only):
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("registry unavailable or oversized")
    mode = "ro" if read_only else "rw"
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode,
                          uri=True, isolation_level=None, timeout=30)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON" if read_only else "PRAGMA synchronous=FULL")
        return con
    except Exception:
        con.close()
        raise


def _history(con):
    schema = con.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
    ).fetchall()
    if schema != [("table", "endpoint_events", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected registry schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("registry size limit exceeded")
    return _read_history(con)


def _read_history(con):
    """Internal row validation; caller must verify schema and transaction."""
    rows = con.execute("SELECT generation,event_digest,nonce,payload FROM endpoint_events "
                       "ORDER BY generation LIMIT ?", (MAX_EVENTS + 1,)).fetchall()
    if len(rows) > MAX_EVENTS:
        raise EvidenceRejected("registry capacity exceeded")
    history = []
    for expected, (generation, pin, nonce, raw) in enumerate(rows, 1):
        if (type(generation) is not int or generation != expected
                or type(raw) is not bytes or not 0 < len(raw) <= MAX_EVENT
                or digest(raw) != pin or strictly_parse(raw, FIELDS)["nonce"] != nonce):
            raise EvidenceRejected("registry index or historical payload corrupted")
        history.append(raw)
    return tuple(history)


def _replay(con, registry, checkpoint):
    return replay(**registry, history=_history(con),
                  independent_generation=checkpoint["generation"],
                  independent_head=checkpoint["head"])


def inspect(path, registry, checkpoint, checkpoint_pin, witnesses):
    approved = verify_checkpoint(registry, checkpoint, checkpoint_pin, witnesses)
    try:
        with closing(_connect(path, True)) as con:
            con.execute("BEGIN")
            outcome = _replay(con, registry, approved)
            con.execute("COMMIT")
            return outcome
    except sqlite3.Error as exc:
        raise EvidenceRejected("read-only registry inspection unavailable") from exc


def append(path, registry, prior_checkpoint, prior_pin, next_checkpoint,
           next_pin, witnesses, event, event_pin):
    """Commit one exact independently signed candidate, never update external pins."""
    before = verify_checkpoint(registry, prior_checkpoint, prior_pin, witnesses)
    after = verify_checkpoint(registry, next_checkpoint, next_pin, witnesses)
    check_hex(event_pin)
    if (type(event) is not bytes or not 0 < len(event) <= MAX_EVENT
            or digest(event) != event_pin or after["head"] != event_pin
            or after["generation"] != before["generation"] + 1):
        raise EvidenceRejected("not the exact signed next generation")
    doc = strictly_parse(event, FIELDS)
    try:
        with closing(_connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con, registry, before)
            con.execute("INSERT INTO endpoint_events VALUES (?,?,?,?)",
                        (after["generation"], event_pin, doc["nonce"], event))
            outcome = _replay(con, registry, after)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic endpoint registration denied") from exc
    return {**outcome, "status": "LOCAL_ENDPOINT_REGISTRY_REQUIRES_EXTERNAL_PIN",
            "checkpoint_digest": next_pin}


def readback(path, registry, checkpoint, checkpoint_pin, witnesses, request):
    if type(request) is not dict or "first" in request or "second" in request:
        raise EvidenceRejected("caller endpoint override denied")
    checked = inspect(path, registry, checkpoint, checkpoint_pin, witnesses)
    if request.get("service_id") != checked["registry_id"]:
        raise EvidenceRejected("registry service mismatch")
    return transport_readback(first=checked["issuer"], second=checked["observer"],
                              **request)
