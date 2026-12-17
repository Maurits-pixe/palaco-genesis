"""v16.6 signed external-anchor intent and read-only interruption recovery.

No external CAS implementation, writes, trust advancement or deployment.
An externally protected observer must provide the current head/count.
GO-13 DRAFT/HOLD/DENY.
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
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_attestation_comparison_ledger_v165 import (
    MAX_ENTRIES, connect, _replay, verify_record,
)

VERSION = "PALACO-BT-CI-ATTESTATION-ANCHOR-RECOVERY-INTENT-V1"
FIELDS = {"version", "ledger_id", "prior_head", "prior_count", "next_head",
          "next_count", "event_nonce", "intent_nonce", "witness_ids",
          "decision", "authorization", "signatures"}
MAX_INTENT = 8192


def _anchor(head, count):
    check_hex(head)
    if (type(count) is not int or not 0 <= count <= MAX_ENTRIES
            or (head == ZERO) != (count == 0)):
        raise EvidenceRejected("invalid independent anchor")
    return head, count


def _body(ledger_id, prior_head, prior_count, event, event_pin, original,
          event_nonce, intent_nonce, archivists, witnesses):
    check_hex(ledger_id)
    check_hex(intent_nonce)
    _anchor(prior_head, prior_count)
    _anchor(event_pin, prior_count + 1)
    if prior_head == event_pin or intent_nonce == event_nonce:
        raise EvidenceRejected("invalid successor or reused nonce domain")
    if (type(witnesses) is not dict or len(witnesses) != 2 or any(
            not isinstance(key, Ed25519PublicKey) or public_id(key) != identity
            for identity, key in witnesses.items())):
        raise EvidenceRejected("two distinct trusted anchor witnesses required")
    result = verify_record(event, event_pin, original, prior_count + 1,
                           prior_head, event_nonce, archivists)
    if (result["status"] != "VERIFIED_PINNED_SIGNED_ATTESTATION_COMPARISON_EVENT"
            or result["event_digest"] != event_pin
            or result["decision"] != "HOLD" or result["authorization"] != "DENY"):
        raise EvidenceRejected("original signed ledger event not verified")
    forbidden = set(archivists) | set(original["trusted_auditors"])
    for side in (original["first"], original["second"]):
        forbidden.update(side["trusted_archivists"])
        forbidden.update(side["trusted_recipients"])
    if forbidden.intersection(witnesses):
        raise EvidenceRejected("anchor witness overlaps direct evidence roles")
    return {"version": VERSION, "ledger_id": ledger_id,
            "prior_head": prior_head, "prior_count": prior_count,
            "next_head": event_pin, "next_count": prior_count + 1,
            "event_nonce": event_nonce, "intent_nonce": intent_nonce,
            "witness_ids": sorted(witnesses),
            "decision": "HOLD", "authorization": "DENY"}


def create_intent(ledger_id, prior_head, prior_count, event, event_pin,
                  original, event_nonce, intent_nonce, archivists, witness_keys):
    if (type(witness_keys) is not tuple or len(witness_keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in witness_keys)):
        raise EvidenceRejected("two independent anchor signing keys required")
    roster = {public_id(k.public_key()): k.public_key() for k in witness_keys}
    body = _body(ledger_id, prior_head, prior_count, event, event_pin,
                 original, event_nonce, intent_nonce, archivists, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in witness_keys}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_INTENT:
        raise EvidenceRejected("anchor intent oversized")
    return raw


def verify_intent(raw, intent_pin, ledger_id, prior_head, prior_count,
                  event, event_pin, original, event_nonce, intent_nonce,
                  archivists, witnesses):
    check_hex(intent_pin)
    if (type(raw) is not bytes or not 0 < len(raw) <= MAX_INTENT
            or digest(raw) != intent_pin):
        raise EvidenceRejected("missing independently retained intent pin")
    doc = strictly_parse(raw, FIELDS)
    body = _body(ledger_id, prior_head, prior_count, event, event_pin,
                 original, event_nonce, intent_nonce, archivists, witnesses)
    if (serialize(doc) != raw or serialize({k: v for k, v in doc.items()
            if k != "signatures"}) != serialize(body)):
        raise EvidenceRejected("anchor intent does not bind exact successor")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(witnesses):
        raise EvidenceRejected("incomplete anchor witness quorum")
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
            raise EvidenceRejected("invalid anchor witness signature") from exc
    return body


def inspect_recovery(path: Path, raw, intent_pin, ledger_id, prior_head,
                     prior_count, prior_originals, event, event_pin, original,
                     event_nonce, intent_nonce, archivists, witnesses,
                     external_head, external_count):
    """Classify a single verified SQLite snapshot; never advance an anchor."""
    body = verify_intent(raw, intent_pin, ledger_id, prior_head, prior_count,
                         event, event_pin, original, event_nonce, intent_nonce,
                         archivists, witnesses)
    before = _anchor(prior_head, prior_count)
    after = _anchor(event_pin, body["next_count"])
    external = _anchor(external_head, external_count)
    if external not in (before, after):
        raise EvidenceRejected("external anchor conflicts with signed transition")
    if type(prior_originals) is not list or len(prior_originals) != prior_count:
        raise EvidenceRejected("complete prior evidence required")
    try:
        with closing(connect(path, read_only=True)) as con:
            con.execute("BEGIN")
            count = con.execute("SELECT COUNT(*) FROM attestation_comparisons").fetchone()[0]
            if count == before[1]:
                _replay(con, before[0], before[1], prior_originals, archivists)
                if external != before:
                    raise EvidenceRejected("external anchor ahead of local evidence")
                classification = "LOCAL_COMMIT_NOT_OBSERVED"
            elif count == after[1]:
                _replay(con, after[0], after[1],
                        [*prior_originals, original], archivists)
                row = con.execute("SELECT payload FROM attestation_comparisons WHERE sequence=?",
                                  (after[1],)).fetchone()
                if row is None or row[0] != event:
                    raise EvidenceRejected("local successor differs from signed intent")
                classification = ("LOCAL_COMMIT_AWAITS_EXTERNAL_CAS" if external == before
                                  else "LOCAL_AND_EXTERNAL_ANCHORS_MATCH")
            else:
                raise EvidenceRejected("unexpected local history length")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("recovery snapshot unavailable or unsettled") from exc
    return {"status": classification, "ledger_id": ledger_id,
            "intent_digest": intent_pin, "prior_head": before[0],
            "prior_count": before[1], "candidate_head": after[0],
            "candidate_count": after[1], "decision": "HOLD",
            "authorization": "DENY"}
