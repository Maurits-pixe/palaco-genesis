"""v17.5 append-only quarantine testimony and independent ledger anchors.

Reconciliation is replayed at registration. Historical inspection verifies
signed testimony, not original snapshots (retain those separately).
No release API, external custody or authorization. HOLD/DENY.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_mixed_publication_v174 as publication

VERSION = "PALACO-BT-CI-MIXED-QUARANTINE-RECORD-V1"
CONFLICTS = {"QUARANTINE_CONFLICTING_GOVERNANCE_HISTORIES",
             "QUARANTINE_EXTERNAL_PUBLICATION_AHEAD",
             "QUARANTINE_CHECKPOINT_DIGEST_CONFLICT"}
EVIDENCE = {"classification", "local_generation", "external_generation",
            "shared_generation", "local_head", "external_head",
            "local_checkpoint_pin", "external_checkpoint_pin", "external_receipt_pin",
            "local_governor_ids"}
FIELDS = EVIDENCE | {"version", "context_digest", "sequence", "previous_digest",
                     "nonce", "incident_digest", "auditor_ids", "decision",
                     "authorization", "signatures"}
MAX_RECORDS = 1024
MAX_BYTES = 8192
SCHEMA = """CREATE TABLE quarantine (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 incident_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);"""


def _context(source, auditors):
    roster = publication.mixed.mixed.endpoint._roster(auditors)
    governors = source["registry"]["governors"]
    publication._context(source["registry"], source["base_checkpoint"],
                         source["base_pin"], source["witnesses"], source["root"],
                         source["root_pin"], source["publication_id"], source["publishers"])
    reserved = set(governors) | set(source["witnesses"]) | set(source["publishers"])
    if set(roster) & reserved:
        raise EvidenceRejected("quarantine auditor overlaps initial evidence roles")
    return digest(serialize({"version": VERSION, "registry_id": source["registry"]["registry_id"],
        "base_pin": source["base_pin"], "root_pin": source["root_pin"],
        "publication_id": source["publication_id"], "governors": sorted(governors),
        "witnesses": sorted(source["witnesses"]), "publishers": sorted(source["publishers"]),
        "auditors": sorted(roster)}))


def _evidence(source, auditors):
    observed = publication.reconcile(**source)
    if (observed["status"] not in CONFLICTS or observed["decision"] != "HOLD"
            or observed["authorization"] != "DENY"):
        raise EvidenceRejected("no verified quarantine incident")
    if set(auditors) & set(observed["local_governor_ids"]):
        raise EvidenceRejected("auditor overlaps historical local governors")
    return {"classification": observed["status"],
            **{k: observed[k] for k in ("local_generation", "external_generation",
                "shared_generation", "local_head", "external_head",
                "external_checkpoint_pin", "local_governor_ids")},
            "local_checkpoint_pin": source["checkpoint_pin"],
            "external_receipt_pin": source["external_receipt_pin"]}


def _anchor(head, count):
    check_hex(head)
    if (type(count) is not int or not 0 <= count <= MAX_RECORDS
            or (head == ZERO) != (count == 0)):
        raise EvidenceRejected("invalid independent quarantine anchor")


def _body(context, evidence, sequence, previous, nonce, auditors):
    _anchor(previous, sequence - 1 if type(sequence) is int else None)
    if not 1 <= sequence <= MAX_RECORDS:
        raise EvidenceRejected("quarantine sequence limit")
    check_hex(context)
    check_hex(nonce)
    if type(evidence) is not dict or set(evidence) != EVIDENCE:
        raise EvidenceRejected("invalid conflict evidence fields")
    if evidence["classification"] not in CONFLICTS:
        raise EvidenceRejected("non-quarantine classification")
    for field in ("local_head", "external_head", "local_checkpoint_pin",
                  "external_checkpoint_pin", "external_receipt_pin"):
        check_hex(evidence[field])
    local, external, shared = (evidence[k] for k in
                              ("local_generation", "external_generation", "shared_generation"))
    if (any(type(x) is not int or not 0 <= x <= 1024 for x in (local, external, shared))
            or shared > min(local, external)):
        raise EvidenceRejected("invalid incident generations")
    category = evidence["classification"]
    if (category == "QUARANTINE_CONFLICTING_GOVERNANCE_HISTORIES"
            and shared >= min(local, external)
            or category == "QUARANTINE_EXTERNAL_PUBLICATION_AHEAD"
            and not (shared == local < external)
            or category == "QUARANTINE_CHECKPOINT_DIGEST_CONFLICT"
            and not (shared == local == external and evidence["local_head"] == evidence["external_head"]
                     and evidence["local_checkpoint_pin"] != evidence["external_checkpoint_pin"])):
        raise EvidenceRejected("inconsistent quarantine classification")
    governors = evidence["local_governor_ids"]
    if type(governors) is not list or not 2 <= len(governors) <= 1026:
        raise EvidenceRejected("invalid historical governor identities")
    for identity in governors:
        check_hex(identity)
    if governors != sorted(set(governors)) or set(governors) & set(auditors):
        raise EvidenceRejected("invalid auditor role separation")
    incident = digest(serialize({k:v for k,v in evidence.items() if k != "local_governor_ids"}))
    return {"version": VERSION, "context_digest": context, **evidence,
            "sequence": sequence, "previous_digest": previous, "nonce": nonce,
            "incident_digest": incident, "auditor_ids": sorted(auditors),
            "decision": "HOLD", "authorization": "DENY"}


def _verify(raw, context, sequence, previous, auditors):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        raise EvidenceRejected("invalid quarantine record size")
    doc = strictly_parse(raw, FIELDS)
    body = _body(context, {k:doc[k] for k in EVIDENCE}, sequence, previous,
                 doc["nonce"], auditors)
    if (serialize(doc) != raw or serialize({k:v for k,v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("quarantine record binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(auditors):
        raise EvidenceRejected("quarantine quorum incomplete")
    from witness_continuity_v63 import signature_check
    for identity, key in auditors.items():
        encoded = signatures[identity]
        signature_check(key, encoded, serialize(body))
        if base64.b64encode(base64.b64decode(encoded)).decode("ascii") != encoded:
            raise EvidenceRejected("noncanonical signature")
    return body


def initialize(path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("quarantine destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def _replay(con, context, auditors, head, count):
    _anchor(head, count)
    schema = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if schema != [("table", "quarantine", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected quarantine schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > publication.mixed.durable.MAX_DB):
        raise EvidenceRejected("quarantine store oversized")
    rows = con.execute("SELECT sequence,record_digest,incident_digest,nonce,payload "
                       "FROM quarantine ORDER BY sequence LIMIT ?", (MAX_RECORDS+1,)).fetchall()
    if len(rows) != count:
        raise EvidenceRejected("quarantine history count mismatch")
    prior = ZERO
    incidents, nonces = set(), set()
    for seq, (number, pin, incident, nonce, raw) in enumerate(rows, 1):
        body = _verify(raw, context, seq, prior, auditors)
        if (number != seq or digest(raw) != pin or body["incident_digest"] != incident
                or body["nonce"] != nonce or incident in incidents or nonce in nonces):
            raise EvidenceRejected("quarantine index or uniqueness mismatch")
        incidents.add(incident)
        nonces.add(nonce)
        prior = pin
    if prior != head:
        raise EvidenceRejected("quarantine rollback or conflicting head")
    return {"status": "VERIFIED_PINNED_QUARANTINE_TESTIMONY",
            "count": count, "head": head, "quarantine": count > 0,
            "decision": "HOLD", "authorization": "DENY"}


def inspect(path, source, auditors, head, count):
    context = _context(source, auditors)
    publication._separate(path, source["path"])
    publication._separate(path, source["local"])
    try:
        with closing(publication.mixed.durable._connect(path, True)) as con:
            con.execute("BEGIN")
            outcome = _replay(con, context, auditors, head, count)
            con.execute("COMMIT")
            return outcome
    except sqlite3.Error as exc:
        raise EvidenceRejected("quarantine inspection unavailable") from exc


def append(path, source, auditors, keys, prior_head, prior_count, nonce):
    context = _context(source, auditors)
    publication._separate(path, source["path"])
    publication._separate(path, source["local"])
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(k, Ed25519PrivateKey) for k in keys)
            or {public_id(k.public_key()) for k in keys} != set(auditors)):
        raise EvidenceRejected("exact quarantine auditor quorum required")
    _anchor(prior_head, prior_count)
    try:
        with closing(publication.mixed.durable._connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _replay(con, context, auditors, prior_head, prior_count)
            evidence = _evidence(source, auditors)
            body = _body(context, evidence, prior_count+1, prior_head, nonce, auditors)
            raw = serialize({**body, "signatures": {
                public_id(k.public_key()): base64.b64encode(
                    k.sign(serialize(body))).decode("ascii") for k in keys}})
            pin = digest(raw)
            con.execute("INSERT INTO quarantine VALUES (?,?,?,?,?)",
                        (prior_count+1, pin, body["incident_digest"], nonce, raw))
            outcome = _replay(con, context, auditors, pin, prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("quarantine registration denied") from exc
    return {**outcome, "status": "LOCAL_QUARANTINE_REQUIRES_INDEPENDENT_PIN",
            "record": raw, "incident_digest": body["incident_digest"]}
