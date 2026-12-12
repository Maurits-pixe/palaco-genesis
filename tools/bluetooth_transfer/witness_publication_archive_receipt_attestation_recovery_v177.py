"""v17.7 recovery testimony with complete historical quarantine replay.

A matching current publication must extend every archived external anchor.
Conflicting local branches remain archived. No release API or authority.
"""
from __future__ import annotations

import base64
from contextlib import closing
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse, signature_check
from witness_handoff_lineage_v79 import ZERO, digest
import witness_publication_archive_receipt_attestation_evidence_vault_v176 as vault

publication = vault.publication
quarantine = vault.quarantine
VERSION = "PALACO-BT-CI-QUARANTINE-RECOVERY-ATTESTATION-V1"
FIELDS = {"version", "context_digest", "vault_head", "vault_count",
          "quarantine_head", "quarantine_count", "generation", "head",
          "checkpoint_digest", "publication_receipt_digest", "nonce",
          "reviewer_ids", "quarantine", "decision", "authorization", "signatures"}
ARG_FIELDS = {"path", "quarantine_path", "source", "auditors", "custodians",
              "quarantine_head", "quarantine_count", "head", "count"}


def _body(archive, reviewers, nonce):
    if type(archive) is not dict or set(archive) != ARG_FIELDS:
        raise EvidenceRejected("exact independently pinned archive context required")
    check_hex(nonce)
    source = archive["source"]
    auditors, custodians = archive["auditors"], archive["custodians"]
    reviewers = publication.mixed.mixed.endpoint._roster(reviewers)
    reserved = (set(auditors) | set(custodians) | set(source["witnesses"]) |
                set(source["publishers"]) | set(source["registry"]["governors"]))
    if set(reviewers) & reserved:
        raise EvidenceRejected("recovery reviewers overlap evidence roles")
    checked = vault.inspect(**archive)
    if (checked["status"] != "VERIFIED_PINNED_QUARANTINE_EVIDENCE"
            or checked["complete"] is not True or checked["quarantine"] is not True
            or checked["count"] != archive["quarantine_count"]
            or checked["decision"] != "HOLD" or checked["authorization"] != "DENY"):
        raise EvidenceRejected("complete nonempty quarantine archive required")
    records = vault._records(archive["quarantine_path"], source, auditors,
                             archive["quarantine_head"], archive["quarantine_count"])
    reports = tuple(strictly_parse(raw, quarantine.FIELDS) for raw in records)
    for report in reports:
        if set(reviewers) & set(report["local_governor_ids"]):
            raise EvidenceRejected("reviewer overlaps historical local governors")
    registry, base_pin = source["registry"], source["base_pin"]
    witnesses, publishers = source["witnesses"], source["publishers"]
    approved, root, roster = publication._context(
        registry, source["base_checkpoint"], base_pin, witnesses, source["root"],
        source["root_pin"], source["publication_id"], publishers)
    generation = source["external_generation"]
    receipt_pin = source["external_receipt_pin"]
    checkpoint_pin = source["checkpoint_pin"]
    publication._separate(source["path"], source["local"])
    try:
        with closing(vault.durable._connect(source["path"], True)) as external:
            external.execute("BEGIN")
            heads, pins = publication._replay(
                external, registry, base_pin, source["root_pin"], root, witnesses,
                source["publication_id"], roster, generation, receipt_pin)
            with closing(vault.durable._connect(source["local"], True)) as local:
                local.execute("BEGIN")
                cp, local_heads, governor_ids = publication._local(
                    local, registry, approved, base_pin, witnesses,
                    source["checkpoint"], checkpoint_pin, roster)
                if (heads != local_heads or pins[-1] != checkpoint_pin
                        or cp["generation"] != generation):
                    raise EvidenceRejected("current local and published histories disagree")
                if set(reviewers) & set(governor_ids):
                    raise EvidenceRejected("reviewer overlaps current historical governors")
                offset = approved["generation"]
                for report in reports:
                    n = report["external_generation"]
                    index = n-offset
                    if (generation < max(n, report["local_generation"])
                            or not 0 <= index < len(heads)
                            or heads[index] != report["external_head"]
                            or pins[index] != report["external_checkpoint_pin"]):
                        raise EvidenceRejected("recovery rolls back archived evidence")
                    if n == offset:
                        original_receipt = ZERO
                    else:
                        row = external.execute(
                            "SELECT receipt_digest FROM publications WHERE generation=?", (n,)).fetchone()
                        if row is None:
                            raise EvidenceRejected("missing historical publication receipt")
                        original_receipt = row[0]
                    if original_receipt != report["external_receipt_pin"]:
                        raise EvidenceRejected("recovery replaces historical publication")
                local.execute("COMMIT")
            external.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("recovery snapshots unavailable") from exc
    return {"version": VERSION, "context_digest": vault._context(source, auditors, custodians),
            "vault_head": archive["head"], "vault_count": archive["count"],
            "quarantine_head": archive["quarantine_head"],
            "quarantine_count": archive["quarantine_count"], "generation": generation,
            "head": cp["head"], "checkpoint_digest": checkpoint_pin,
            "publication_receipt_digest": receipt_pin, "nonce": nonce,
            "reviewer_ids": sorted(reviewers), "quarantine": True,
            "decision": "HOLD", "authorization": "DENY"}


def sign(archive, keys, nonce):
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in keys)):
        raise EvidenceRejected("two recovery signing keys required")
    roster = {public_id(k.public_key()): k.public_key() for k in keys}
    body = _body(archive, roster, nonce)
    return serialize({**body, "signatures": {public_id(k.public_key()):
                     base64.b64encode(k.sign(serialize(body))).decode("ascii") for k in keys}})


def verify(raw, independent_pin, archive, reviewers, nonce):
    check_hex(independent_pin)
    if type(raw) is not bytes or not 0 < len(raw) <= 8192 or digest(raw) != independent_pin:
        raise EvidenceRejected("recovery attestation not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    body = _body(archive, reviewers, nonce)
    if (serialize(doc) != raw or serialize({k:v for k,v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("recovery attestation binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(reviewers):
        raise EvidenceRejected("recovery quorum incomplete")
    for identity, key in reviewers.items():
        encoded = signatures[identity]
        signature_check(key, encoded, serialize(body))
        if base64.b64encode(base64.b64decode(encoded)).decode("ascii") != encoded:
            raise EvidenceRejected("noncanonical recovery signature")
    return {**body, "status": "VERIFIED_RECOVERY_TESTIMONY_QUARANTINE_RETAINED",
            "attestation_digest": independent_pin}
