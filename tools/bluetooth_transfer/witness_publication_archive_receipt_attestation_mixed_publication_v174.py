"""v17.4 separate mixed checkpoint publication reference and reconciliation.

No remote service, trust activation, or automatic anchor advancement.
Two publication keys attest exact checkpoint succession. HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_mixed_registry_v173 as mixed

VERSION = "PALACO-BT-CI-MIXED-CHECKPOINT-PUBLICATION-V1"
FIELDS = {"version", "registry_id", "publication_id", "base_pin", "root_pin",
          "generation", "prior_checkpoint_pin", "checkpoint_pin", "head",
          "previous_receipt", "publisher_ids", "decision", "authorization", "signatures"}
SCHEMA = """CREATE TABLE publications (
 generation INTEGER PRIMARY KEY CHECK(generation > 0),
 receipt_digest TEXT NOT NULL UNIQUE,
 checkpoint_digest TEXT NOT NULL UNIQUE,
 checkpoint BLOB NOT NULL,
 receipt BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("publication destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _separate(path, local):
    if (not isinstance(path, Path) or not isinstance(local, Path)
            or path.resolve() == local.resolve()
            or (path.exists() and local.exists() and path.samefile(local))):
        raise EvidenceRejected("publication store must be separate")


def _context(registry, base_checkpoint, base_pin, witnesses, root, root_pin,
             publication_id, publishers):
    check_hex(publication_id)
    approved = mixed.durable.verify_checkpoint(registry, base_checkpoint, base_pin, witnesses)
    offset = approved["generation"]
    first = mixed._verify_checkpoint(registry, base_pin, offset, root, root_pin, witnesses)
    bridge = mixed._bridge(registry, approved, base_pin)
    if first["generation"] != offset or first["head"] != bridge:
        raise EvidenceRejected("publication root must be exact frozen bridge")
    roster = mixed.mixed.endpoint._roster(publishers)
    if set(roster) & (set(registry["governors"]) | set(witnesses)):
        raise EvidenceRejected("publication keys overlap initial evidence roles")
    return approved, first, roster


def _body(registry, publication_id, base_pin, root_pin, cp, prior_pin,
          cp_pin, previous_receipt, publishers):
    for pin in (publication_id, base_pin, root_pin, prior_pin, cp_pin, previous_receipt):
        check_hex(pin)
    return {"version": VERSION, "registry_id": registry["registry_id"],
            "publication_id": publication_id, "base_pin": base_pin, "root_pin": root_pin,
            "generation": cp["generation"], "prior_checkpoint_pin": prior_pin,
            "checkpoint_pin": cp_pin, "head": cp["head"],
            "previous_receipt": previous_receipt, "publisher_ids": sorted(publishers),
            "decision": "HOLD", "authorization": "DENY"}


def _verify_receipt(raw, body, publishers):
    if type(raw) is not bytes or not 0 < len(raw) <= mixed.mixed.endpoint.MAX_EVENT:
        raise EvidenceRejected("invalid publication receipt")
    doc = strictly_parse(raw, FIELDS)
    if (serialize(doc) != raw or serialize({k:v for k,v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("publication receipt binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(publishers):
        raise EvidenceRejected("publication quorum incomplete")
    for identity, key in publishers.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text signature")
            binary = base64.b64decode(encoded, validate=True)
            if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
                raise ValueError("noncanonical signature")
            key.verify(binary, serialize(body))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid publication signature") from exc


def _replay(con, registry, base_pin, root_pin, first, witnesses, publication_id,
            publishers, generation, receipt_pin):
    check_hex(receipt_pin)
    offset = first["generation"]
    if type(generation) is not int or not offset <= generation <= mixed.mixed.endpoint.MAX_EVENTS:
        raise EvidenceRejected("invalid external generation")
    schema = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if schema != [("table", "publications", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected publication schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected publication journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > mixed.durable.MAX_DB):
        raise EvidenceRejected("publication store oversized")
    rows = con.execute("SELECT generation,receipt_digest,checkpoint_digest,checkpoint,receipt "
                       "FROM publications ORDER BY generation LIMIT ?",
                       (mixed.mixed.endpoint.MAX_EVENTS + 1,)).fetchall()
    if len(rows) != generation - offset:
        raise EvidenceRejected("external publication count mismatch")
    prior_pin, previous_receipt = root_pin, ZERO
    heads = [first["head"]]
    checkpoints = [root_pin]
    for expected, (number, pin, cp_pin, cp_raw, raw) in enumerate(rows, offset + 1):
        cp = mixed._verify_checkpoint(registry, base_pin, offset, cp_raw, cp_pin, witnesses)
        if (number != expected or cp["generation"] != expected
                or type(raw) is not bytes or digest(raw) != pin):
            raise EvidenceRejected("publication index corrupted")
        body = _body(registry, publication_id, base_pin, root_pin, cp, prior_pin,
                     cp_pin, previous_receipt, publishers)
        _verify_receipt(raw, body, publishers)
        heads.append(cp["head"])
        checkpoints.append(cp_pin)
        prior_pin, previous_receipt = cp_pin, pin
    if previous_receipt != receipt_pin:
        raise EvidenceRejected("external publication rollback or split history")
    return heads, checkpoints


def _local(con, registry, approved, base_pin, witnesses, checkpoint, pin, publishers):
    cp = mixed._verify_checkpoint(registry, base_pin, approved["generation"],
                                   checkpoint, pin, witnesses)
    state, history = mixed._frozen(con, registry, approved, base_pin)
    extension = mixed._extension(con, approved["generation"])
    result = mixed.mixed._inspect_snapshot(state, history, registry, base_pin, witnesses,
                                            extension, cp["generation"], cp["head"])
    if set(publishers) & (set(result["active_governor_ids"]) |
                         set(result["retired_governor_ids"])):
        raise EvidenceRejected("publication keys overlap historical governors")
    return (cp, [mixed._bridge(registry, approved, base_pin)] + [digest(x) for x in extension],
            sorted(set(result["active_governor_ids"]) | set(result["retired_governor_ids"])))


def publish(path, local, registry, base_checkpoint, base_pin, witnesses, root, root_pin,
            publication_id, publishers, keys, prior_generation, prior_receipt_pin,
            checkpoint, checkpoint_pin):
    """Atomically append one checkpoint to separate reference custody."""
    _separate(path, local)
    approved, first, roster = _context(registry, base_checkpoint, base_pin, witnesses,
                                       root, root_pin, publication_id, publishers)
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(k, Ed25519PrivateKey) for k in keys)
            or {public_id(k.public_key()) for k in keys} != set(roster)):
        raise EvidenceRejected("exact publication quorum required")
    try:
        with closing(mixed.durable._connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            heads, pins = _replay(con, registry, base_pin, root_pin, first, witnesses,
                                  publication_id, roster, prior_generation, prior_receipt_pin)
            with closing(mixed.durable._connect(local, True)) as source:
                source.execute("BEGIN")
                cp, local_heads, local_governor_ids = _local(source, registry, approved, base_pin, witnesses,
                                         checkpoint, checkpoint_pin, roster)
                if cp["generation"] != prior_generation + 1 or local_heads[:-1] != heads:
                    raise EvidenceRejected("local history is not exact published successor")
                body = _body(registry, publication_id, base_pin, root_pin, cp, pins[-1],
                             checkpoint_pin, prior_receipt_pin, roster)
                receipt = serialize({**body, "signatures": {
                    public_id(k.public_key()): base64.b64encode(
                        k.sign(serialize(body))).decode("ascii") for k in keys}})
                pin = digest(receipt)
                con.execute("INSERT INTO publications VALUES (?,?,?,?,?)",
                            (cp["generation"], pin, checkpoint_pin, checkpoint, receipt))
                _replay(con, registry, base_pin, root_pin, first, witnesses,
                        publication_id, roster, cp["generation"], pin)
                con.execute("COMMIT")
                source.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("publication transaction failed or unsettled") from exc
    return {"status": "REFERENCE_PUBLICATION_COMMITTED_REQUIRES_EXTERNAL_PIN",
            "generation": cp["generation"], "head": cp["head"], "receipt_digest": pin,
            "receipt": receipt, "decision": "HOLD", "authorization": "DENY"}


def reconcile(path, local, registry, base_checkpoint, base_pin, witnesses, root, root_pin,
              publication_id, publishers, external_generation, external_receipt_pin,
              checkpoint, checkpoint_pin):
    """Compare two independently pinned snapshots; never repair or auto-publish."""
    _separate(path, local)
    approved, first, roster = _context(registry, base_checkpoint, base_pin, witnesses,
                                       root, root_pin, publication_id, publishers)
    try:
        with closing(mixed.durable._connect(path, True)) as con:
            con.execute("BEGIN")
            heads, pins = _replay(con, registry, base_pin, root_pin, first, witnesses,
                                  publication_id, roster, external_generation, external_receipt_pin)
            with closing(mixed.durable._connect(local, True)) as source:
                source.execute("BEGIN")
                cp, local_heads, local_governor_ids = _local(source, registry, approved, base_pin, witnesses,
                                         checkpoint, checkpoint_pin, roster)
                shared = 0
                for a, b in zip(heads, local_heads):
                    if a != b:
                        break
                    shared += 1
                if shared < min(len(heads), len(local_heads)):
                    status = "QUARANTINE_CONFLICTING_GOVERNANCE_HISTORIES"
                elif len(heads) > len(local_heads):
                    status = "QUARANTINE_EXTERNAL_PUBLICATION_AHEAD"
                elif len(heads) < len(local_heads):
                    status = "LOCAL_HISTORY_AWAITS_PUBLICATION"
                elif pins[-1] != checkpoint_pin:
                    status = "QUARANTINE_CHECKPOINT_DIGEST_CONFLICT"
                else:
                    status = "VERIFIED_MATCHING_PUBLICATION"
                receipt = None
                if external_generation > first["generation"]:
                    receipt = con.execute("SELECT receipt FROM publications WHERE generation=?",
                                          (external_generation,)).fetchone()[0]
                source.execute("COMMIT")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("publication readback unavailable") from exc
    return {"status": status, "local_generation": cp["generation"],
            "external_generation": external_generation, "shared_generation":
            approved["generation"] + shared - 1, "receipt": receipt,
            "receipt_digest": external_receipt_pin, "local_head": local_heads[-1],
            "external_head": heads[-1], "external_checkpoint_pin": pins[-1],
            "local_governor_ids": local_governor_ids, "decision": "HOLD", "authorization": "DENY"}
