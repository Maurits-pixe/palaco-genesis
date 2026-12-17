"""v17.8 signed recovery ledger, full historical replay and continuity.

Original snapshot configurations and independent pins must be retained
separately. Checkpoints never authorize release or advance external custody.
"""
from __future__ import annotations

import base64
from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse, signature_check
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_recovery_v177 as recovery

vault = recovery.vault
publication = recovery.publication
quarantine = recovery.quarantine
VERSION = "PALACO-BT-CI-RECOVERY-LEDGER-CHECKPOINT-V1"
FIELDS = {"version", "context_digest", "sequence", "previous_digest",
          "attestation_digest", "generation", "head", "vault_head", "vault_count",
          "quarantine_head", "quarantine_count", "witness_ids", "quarantine",
          "decision", "authorization", "signatures"}
ORIGINAL_FIELDS = {"archive", "attestation_pin", "nonce"}
SCHEMA = """CREATE TABLE recovery_records (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 record_digest TEXT NOT NULL UNIQUE,
 attestation_digest TEXT NOT NULL UNIQUE,
 nonce TEXT NOT NULL UNIQUE,
 attestation BLOB NOT NULL,
 checkpoint BLOB NOT NULL
);"""


def initialize(path):
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("recovery ledger destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(SCHEMA)


def _original(path, original, reviewers, witnesses):
    if type(original) is not dict or set(original) != ORIGINAL_FIELDS:
        raise EvidenceRejected("exact original attestation evidence required")
    archive = original["archive"]
    if type(archive) is not dict or set(archive) != recovery.ARG_FIELDS:
        raise EvidenceRejected("exact original archive required")
    source = archive["source"]
    for other in (archive["path"], archive["quarantine_path"],
                  source["path"], source["local"]):
        publication._separate(path, other)
    roster = publication.mixed.mixed.endpoint._roster
    reviewers, witnesses = roster(reviewers), roster(witnesses)
    forbidden = (set(reviewers) | set(archive["auditors"]) | set(archive["custodians"])
                 | set(source["witnesses"]) | set(source["publishers"])
                 | set(source["registry"]["governors"]))
    if set(witnesses) & forbidden:
        raise EvidenceRejected("ledger witnesses overlap evidence roles")
    return digest(serialize({"version": VERSION,
                "vault_context": vault._context(source, archive["auditors"], archive["custodians"]),
                "reviewers": sorted(reviewers), "witnesses": sorted(witnesses)}))


def _continuity(archive, current, prior, witnesses):
    source = archive["source"]
    records = vault._records(archive["quarantine_path"], source, archive["auditors"],
                             current["quarantine_head"], current["quarantine_count"])
    for raw in records:
        report = strictly_parse(raw, quarantine.FIELDS)
        if set(witnesses) & set(report["local_governor_ids"]):
            raise EvidenceRejected("ledger witness overlaps historical governor")
    if prior is not None:
        if (current["generation"] < prior["generation"]
                or current["quarantine_count"] < prior["quarantine_count"]
                or current["vault_count"] < prior["vault_count"]
                or (current["generation"], current["quarantine_count"], current["vault_count"])
                   == (prior["generation"], prior["quarantine_count"], prior["vault_count"])):
            raise EvidenceRejected("recovery must advance without rollback")
        if digest(records[prior["quarantine_count"]-1]) != prior["quarantine_head"]:
            raise EvidenceRejected("quarantine prefix replaced")
        with closing(vault._connect(archive["path"], True)) as con:
            con.execute("BEGIN")
            vault._replay(con, source, archive["auditors"], archive["custodians"],
                          vault._context(source, archive["auditors"], archive["custodians"]),
                          records, current["vault_head"], current["vault_count"])
            row = con.execute("SELECT record_digest FROM evidence WHERE sequence=?",
                              (prior["vault_count"],)).fetchone()
            if row != (prior["vault_head"],):
                raise EvidenceRejected("vault prefix replaced")
            con.execute("COMMIT")
    registry, base_pin = source["registry"], source["base_pin"]
    approved, root, roster = publication._context(
        registry, source["base_checkpoint"], base_pin, source["witnesses"],
        source["root"], source["root_pin"], source["publication_id"], source["publishers"])
    with closing(vault.durable._connect(source["path"], True)) as external:
        external.execute("BEGIN")
        heads, pins = publication._replay(external, registry, base_pin,
            source["root_pin"], root, source["witnesses"], source["publication_id"],
            roster, current["generation"], current["publication_receipt_digest"])
        with closing(vault.durable._connect(source["local"], True)) as local:
            local.execute("BEGIN")
            cp, local_heads, governors = publication._local(local, registry, approved,
                base_pin, source["witnesses"], source["checkpoint"], current["checkpoint_digest"], roster)
            if (heads != local_heads or pins[-1] != current["checkpoint_digest"]
                    or cp["head"] != current["head"] or set(witnesses) & set(governors)):
                raise EvidenceRejected("recovery state or witness roles changed")
            if prior is not None:
                index = prior["generation"] - approved["generation"]
                if (not 0 <= index < len(heads) or heads[index] != prior["head"]
                        or pins[index] != prior["checkpoint_digest"]):
                    raise EvidenceRejected("published recovery prefix replaced")
                receipt = ZERO if index == 0 else external.execute(
                    "SELECT receipt_digest FROM publications WHERE generation=?",
                    (prior["generation"],)).fetchone()[0]
                if receipt != prior["publication_receipt_digest"]:
                    raise EvidenceRejected("recovery receipt prefix replaced")
            local.execute("COMMIT")
        external.execute("COMMIT")


def _verified(path, original, raw, reviewers, witnesses, prior):
    context = _original(path, original, reviewers, witnesses)
    outcome = recovery.verify(raw, original["attestation_pin"], original["archive"],
                              reviewers, original["nonce"])
    if (outcome["status"] != "VERIFIED_RECOVERY_TESTIMONY_QUARANTINE_RETAINED"
            or outcome["quarantine"] is not True or outcome["authorization"] != "DENY"
            or outcome["decision"] != "HOLD"):
        raise EvidenceRejected("not a recovery attestation")
    _continuity(original["archive"], outcome, prior, witnesses)
    return context, outcome


def _body(context, seq, previous, verified, witnesses):
    quarantine._anchor(previous, seq-1)
    if not 1 <= seq <= quarantine.MAX_RECORDS:
        raise EvidenceRejected("recovery ledger capacity exceeded")
    return {"version": VERSION, "context_digest": context, "sequence": seq,
            "previous_digest": previous, "attestation_digest": verified["attestation_digest"],
            **{k:verified[k] for k in ("generation", "head", "vault_head", "vault_count",
                                      "quarantine_head", "quarantine_count")},
            "witness_ids": sorted(witnesses), "quarantine": True,
            "decision": "HOLD", "authorization": "DENY"}


def _verify_checkpoint(raw, body, witnesses):
    if type(raw) is not bytes or not 0 < len(raw) <= 8192:
        raise EvidenceRejected("invalid recovery checkpoint size")
    doc = strictly_parse(raw, FIELDS)
    if (serialize(doc) != raw or serialize({k:v for k,v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("recovery checkpoint binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(witnesses):
        raise EvidenceRejected("recovery checkpoint quorum incomplete")
    for identity, key in witnesses.items():
        encoded = signatures[identity]
        signature_check(key, encoded, serialize(body))
        if base64.b64encode(base64.b64decode(encoded)).decode("ascii") != encoded:
            raise EvidenceRejected("noncanonical checkpoint signature")


def _replay(con, path, originals, reviewers, witnesses, head, count):
    quarantine._anchor(head, count)
    if type(originals) is not tuple or len(originals) != count:
        raise EvidenceRejected("complete original recovery history required")
    schema = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if schema != [("table", "recovery_records", SCHEMA.rstrip(";"))]:
        raise EvidenceRejected("unexpected recovery ledger schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > vault.durable.MAX_DB):
        raise EvidenceRejected("recovery ledger oversized")
    rows = con.execute("SELECT sequence,record_digest,attestation_digest,nonce,"
                       "attestation,checkpoint FROM recovery_records ORDER BY sequence "
                       "LIMIT ?", (quarantine.MAX_RECORDS+1,)).fetchall()
    if len(rows) != count:
        raise EvidenceRejected("recovery ledger count mismatch")
    previous, prior, context = ZERO, None, None
    nonces = set()
    for seq, (number, pin, att_pin, nonce, raw, checkpoint) in enumerate(rows, 1):
        next_context, verified = _verified(path, originals[seq-1], raw, reviewers, witnesses, prior)
        if context is not None and context != next_context:
            raise EvidenceRejected("recovery ledger context replaced")
        context = next_context
        body = _body(context, seq, previous, verified, witnesses)
        _verify_checkpoint(checkpoint, body, witnesses)
        if (number != seq or digest(checkpoint) != pin
                or att_pin != verified["attestation_digest"] or nonce != verified["nonce"]
                or nonce in nonces):
            raise EvidenceRejected("recovery ledger index or nonce mismatch")
        nonces.add(nonce)
        previous, prior = pin, verified
    if previous != head:
        raise EvidenceRejected("recovery ledger rollback or split history")
    return prior, context


def inspect(path, originals, reviewers, witnesses, head, count):
    try:
        with closing(vault.durable._connect(path, True)) as con:
            con.execute("BEGIN")
            _replay(con, path, originals, reviewers, witnesses, head, count)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("recovery ledger inspection unavailable") from exc
    return {"status": "VERIFIED_PINNED_RECOVERY_LEDGER", "head": head, "count": count,
            "quarantine": True, "decision": "HOLD", "authorization": "DENY"}


def append(path, originals, reviewers, witnesses, keys, prior_head, prior_count,
           original, attestation):
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(k, Ed25519PrivateKey) for k in keys)
            or {public_id(k.public_key()) for k in keys} != set(witnesses)):
        raise EvidenceRejected("exact recovery ledger witness quorum required")
    quarantine._anchor(prior_head, prior_count)
    try:
        with closing(vault.durable._connect(path, False)) as con:
            con.execute("BEGIN IMMEDIATE")
            prior, context = _replay(con, path, originals, reviewers, witnesses,
                                     prior_head, prior_count)
            next_context, verified = _verified(path, original, attestation,
                                               reviewers, witnesses, prior)
            if context is not None and context != next_context:
                raise EvidenceRejected("recovery ledger context replaced")
            body = _body(next_context, prior_count+1, prior_head, verified, witnesses)
            raw = serialize({**body, "signatures": {public_id(k.public_key()):
                            base64.b64encode(k.sign(serialize(body))).decode("ascii") for k in keys}})
            pin = digest(raw)
            con.execute("INSERT INTO recovery_records VALUES (?,?,?,?,?,?)",
                        (prior_count+1, pin, verified["attestation_digest"],
                         verified["nonce"], attestation, raw))
            _replay(con, path, originals+(original,), reviewers, witnesses, pin, prior_count+1)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic recovery ledger registration denied") from exc
    return {"status": "LOCAL_RECOVERY_LEDGER_REQUIRES_INDEPENDENT_PIN",
            "head": pin, "count": prior_count+1, "checkpoint": raw,
            "quarantine": True, "decision": "HOLD", "authorization": "DENY"}
