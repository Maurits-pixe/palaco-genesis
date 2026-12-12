"""v17.6 evidence vault: independently pinned, signed snapshot custody.

Each record binds an existing quarantine event and two validated SQLite
snapshots. Replay reconstructs the incident from archived evidence.
Logical append-only reference, not WORM media or external custody. HOLD/DENY.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse, signature_check
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_quarantine_v175 as quarantine

publication = quarantine.publication
durable = publication.mixed.durable
VERSION = "PALACO-BT-CI-QUARANTINE-EVIDENCE-VAULT-V1"
FIELDS = {"version", "context_digest", "sequence", "previous_digest",
          "quarantine_record_digest", "incident_digest", "local_snapshot_digest",
          "publication_snapshot_digest", "checkpoint_digest", "custodian_ids",
          "decision", "authorization", "signatures"}
MAX_DB = 128 * 1024 * 1024
MAX_SNAPSHOT = durable.MAX_DB
MAX_RECORDS = 1024
SCHEMA = """CREATE TABLE evidence (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 quarantine_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL,
 local_snapshot BLOB NOT NULL,
 publication_snapshot BLOB NOT NULL,
 checkpoint BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("vault destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _connect(path, read_only):
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("vault unavailable or oversized")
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


def _context(source, auditors, custodians):
    roster = publication.mixed.mixed.endpoint._roster(custodians)
    base = quarantine._context(source, auditors)
    reserved = (set(auditors) | set(source["registry"]["governors"]) |
                set(source["witnesses"]) | set(source["publishers"]))
    if set(roster) & reserved:
        raise EvidenceRejected("vault custodian overlaps evidence roles")
    return digest(serialize({"version": VERSION, "quarantine_context": base,
                             "custodian_ids": sorted(roster)}))


def _records(path, source, auditors, head, count):
    context = quarantine._context(source, auditors)
    try:
        with closing(durable._connect(path, True)) as con:
            con.execute("BEGIN")
            quarantine._replay(con, context, auditors, head, count)
            rows = con.execute("SELECT payload FROM quarantine ORDER BY sequence").fetchall()
            con.execute("COMMIT")
            return tuple(row[0] for row in rows)
    except sqlite3.Error as exc:
        raise EvidenceRejected("quarantine evidence snapshot unavailable") from exc


def _snapshot(path):
    """SQLite backup of a consistent committed snapshot, not raw file copying."""
    try:
        with closing(durable._connect(path, True)) as source, tempfile.TemporaryDirectory() as tmp:
            target_path = Path(tmp) / "snapshot.sqlite"
            with closing(sqlite3.connect(target_path)) as target:
                source.backup(target)
            if not 0 < target_path.stat().st_size <= MAX_SNAPSHOT:
                raise EvidenceRejected("archived snapshot size exceeds limit")
            return target_path.read_bytes()
    except sqlite3.Error as exc:
        raise EvidenceRejected("snapshot backup unavailable") from exc


def _body(context, seq, previous, record, local, external, checkpoint, custodians):
    quarantine._anchor(previous, seq-1)
    if not 1 <= seq <= MAX_RECORDS:
        raise EvidenceRejected("vault capacity exceeded")
    for blob, limit in ((record, quarantine.MAX_BYTES), (local, MAX_SNAPSHOT),
                        (external, MAX_SNAPSHOT), (checkpoint, quarantine.MAX_BYTES)):
        if type(blob) is not bytes or not 0 < len(blob) <= limit:
            raise EvidenceRejected("invalid bounded evidence bytes")
    report = strictly_parse(record, quarantine.FIELDS)
    if set(custodians) & set(report["local_governor_ids"]):
        raise EvidenceRejected("custodian overlaps historical local governors")
    if digest(checkpoint) != report["local_checkpoint_pin"]:
        raise EvidenceRejected("local checkpoint differs from incident")
    return {"version": VERSION, "context_digest": context, "sequence": seq,
            "previous_digest": previous, "quarantine_record_digest": digest(record),
            "incident_digest": report["incident_digest"], "local_snapshot_digest": digest(local),
            "publication_snapshot_digest": digest(external),
            "checkpoint_digest": digest(checkpoint), "custodian_ids": sorted(custodians),
            "decision": "HOLD", "authorization": "DENY"}


def _reproduce(source, auditors, record, local, external, checkpoint):
    report = strictly_parse(record, quarantine.FIELDS)
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "local.sqlite", Path(tmp) / "publication.sqlite"
        a.write_bytes(local)
        b.write_bytes(external)
        historical = dict(source, local=a, path=b, checkpoint=checkpoint,
                          checkpoint_pin=report["local_checkpoint_pin"],
                          external_generation=report["external_generation"],
                          external_receipt_pin=report["external_receipt_pin"])
        observed = quarantine._evidence(historical, auditors)
    if serialize(observed) != serialize({k:report[k] for k in quarantine.EVIDENCE}):
        raise EvidenceRejected("archived sources do not reproduce signed incident")


def _schema(con):
    rows = con.execute("SELECT type,name,sql FROM sqlite_master "
                       "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if rows != [("table", "evidence", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected evidence vault schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected vault journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("vault capacity exceeded")


def _replay(con, source, auditors, custodians, context, records, head, count):
    quarantine._anchor(head, count)
    if count > len(records):
        raise EvidenceRejected("vault extends beyond quarantine history")
    _schema(con)
    if con.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] != count:
        raise EvidenceRejected("vault count differs from independent anchor")
    previous = ZERO
    rows = con.execute("SELECT sequence,record_digest,quarantine_digest,payload,"
                       "local_snapshot,publication_snapshot,checkpoint "
                       "FROM evidence ORDER BY sequence")
    for seq, row in enumerate(rows, 1):
        number, pin, incident_pin, raw, local, external, cp = row
        record = records[seq-1]
        body = _body(context, seq, previous, record, local, external, cp, custodians)
        if (number != seq or incident_pin != digest(record)
                or type(raw) is not bytes or digest(raw) != pin):
            raise EvidenceRejected("vault index mismatch")
        doc = strictly_parse(raw, FIELDS)
        if (serialize(doc) != raw or serialize({k:v for k,v in doc.items()
                if k != "signatures"}) != serialize(body)):
            raise EvidenceRejected("vault snapshot binding mismatch")
        signatures = doc["signatures"]
        if type(signatures) is not dict or set(signatures) != set(custodians):
            raise EvidenceRejected("vault custody quorum incomplete")
        for identity, key in custodians.items():
            encoded = signatures[identity]
            signature_check(key, encoded, serialize(body))
            if base64.b64encode(base64.b64decode(encoded)).decode("ascii") != encoded:
                raise EvidenceRejected("noncanonical custody signature")
        _reproduce(source, auditors, record, local, external, cp)
        previous = pin
    if previous != head:
        raise EvidenceRejected("vault rollback or conflicting head")
    return {"status": "VERIFIED_PINNED_QUARANTINE_EVIDENCE",
            "head": head, "count": count, "quarantine_count": len(records),
            "complete": count == len(records), "quarantine": bool(records),
            "decision": "HOLD", "authorization": "DENY"}


def _separate(path, quarantine_path, source):
    for a, b in ((path, quarantine_path), (path, source["local"]),
                 (path, source["path"]), (quarantine_path, source["local"]),
                 (quarantine_path, source["path"])):
        publication._separate(a, b)


def inspect(path, quarantine_path, source, auditors, custodians,
            quarantine_head, quarantine_count, head, count):
    _separate(path, quarantine_path, source)
    context = _context(source, auditors, custodians)
    records = _records(quarantine_path, source, auditors, quarantine_head, quarantine_count)
    try:
        with closing(_connect(path, True)) as con:
            con.execute("BEGIN")
            outcome = _replay(con, source, auditors, custodians, context, records, head, count)
            con.execute("COMMIT")
            return outcome
    except sqlite3.Error as exc:
        raise EvidenceRejected("vault inspection unavailable") from exc


def append(path, quarantine_path, source, auditors, custodians, keys,
           quarantine_head, quarantine_count, prior_head, prior_count):
    _separate(path, quarantine_path, source)
    context = _context(source, auditors, custodians)
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(k, Ed25519PrivateKey) for k in keys)
            or {public_id(k.public_key()) for k in keys} != set(custodians)):
        raise EvidenceRejected("exact custody signing quorum required")
    quarantine._anchor(prior_head, prior_count)
    records = _records(quarantine_path, source, auditors, quarantine_head, quarantine_count)
    if prior_count >= len(records):
        raise EvidenceRejected("no next quarantine event to archive")
    try:
        with closing(_connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con, source, auditors, custodians, context, records, prior_head, prior_count)
            record = records[prior_count]
            local, external = _snapshot(source["local"]), _snapshot(source["path"])
            cp = source["checkpoint"]
            body = _body(context, prior_count+1, prior_head, record, local, external, cp, custodians)
            _reproduce(source, auditors, record, local, external, cp)
            raw = serialize({**body, "signatures": {
                public_id(k.public_key()): base64.b64encode(
                    k.sign(serialize(body))).decode("ascii") for k in keys}})
            pin = digest(raw)
            con.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                        (prior_count+1, pin, digest(record), raw, local, external, cp))
            outcome = _replay(con, source, auditors, custodians, context, records, pin, prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic evidence registration denied") from exc
    return {**outcome, "status": "LOCAL_EVIDENCE_VAULT_REQUIRES_INDEPENDENT_PIN",
            "record": raw}
