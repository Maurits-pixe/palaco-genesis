"""PALACO Bluetooth v14.1 — signed, read-only interrupted-commit assessment.

A dual-auditor signed recovery ticket binds exactly ONE preverified v13.9
receipt to independently pinned prior SQLite history, nonce, and successor
digest. The inspector acquires a single read-only SQLite snapshot and
independently replays either (a) the unchanged prior history or (b) the exact
single committed candidate. Any other row count, altered receipt, broken
prior history or unexpected rollback journal fails closed.

A PREPARED_NOT_COMMITTED result is NOT permission to retry; COMMITTED_EXACT
is NOT permission to reissue. Neither result automatically writes, changes
external pins, issues receipts or grants GO-13 authorization.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path
import sqlite3
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_comparison_receipts_v139 import (
    FIELDS as RECEIPT_FIELDS, MAX_HISTORY, MAX_RECEIPT_BYTES,
    _roster, verify_receipt,
)
from witness_publication_archive_receipt_comparison_ledger_v140 import (
    MAX_DATABASE_BYTES, _rows, _replay,
)

VERSION = "PALACO-BT-CI-INTERRUPTED-COMPARISON-RECOVERY-V1"
FIELDS = {"version", "prior_head", "prior_count", "candidate_digest",
          "candidate_sequence", "nonce", "pair_digest",
          "auditor_ids", "decision", "authorization", "signatures"}
MAX_TICKET_BYTES = 8192


def _auditors(roster: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(roster) is not dict or len(roster) != 2 or any(
            type(identity) is not str
            or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in roster.items())):
        raise EvidenceRejected("two independently trusted recovery auditors required")
    return roster


def _candidate_body(candidate: bytes, independent_prior_head: str,
                    independent_prior_count: int,
                    independent_source: dict,
                    trusted_custodians: dict[str, Ed25519PublicKey],
                    auditor_roster: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_prior_head)
    _auditors(auditor_roster)
    _roster(trusted_custodians)
    if (type(independent_prior_count) is not int
            or not 0 <= independent_prior_count < MAX_HISTORY
            or type(candidate) is not bytes
            or not candidate or len(candidate) > MAX_RECEIPT_BYTES
            or type(independent_source) is not dict
            or set(independent_source) != {"first", "second", "nonce"}):
        raise EvidenceRejected("invalid independently sourced recovery candidate")
    receipt = strictly_parse(candidate, RECEIPT_FIELDS)
    if serialize(receipt) != candidate:
        raise EvidenceRejected("noncanonical recovery candidate")
    verified = verify_receipt(
        candidate, digest(candidate),
        independent_source["first"], independent_source["second"],
        independent_prior_count + 1,
        independent_prior_head, independent_source["nonce"],
        trusted_custodians)
    if (verified["authorization"] != "DENY"
            or verified["sequence"] != independent_prior_count + 1):
        raise EvidenceRejected("unverified signed recovery candidate")
    pair_digest = digest(serialize({
        "first_report": verified["first_report"],
        "second_report": verified["second_report"]}))
    return {"version": VERSION,
            "prior_head": independent_prior_head,
            "prior_count": independent_prior_count,
            "candidate_digest": digest(candidate),
            "candidate_sequence": independent_prior_count + 1,
            "nonce": independent_source["nonce"],
            "pair_digest": pair_digest,
            "auditor_ids": sorted(auditor_roster),
            "decision": "HOLD", "authorization": "DENY"}


def create_ticket(candidate: bytes, independent_prior_head: str,
                  independent_prior_count: int, independent_source: dict,
                  trusted_custodians: dict[str, Ed25519PublicKey],
                  auditors: tuple[Ed25519PrivateKey,
                                  Ed25519PrivateKey]) -> bytes:
    """Create a proposed ticket; its digest must be independently retained."""
    if type(auditors) is not tuple or len(auditors) != 2:
        raise EvidenceRejected("two distinct ticket signing auditors required")
    roster = {public_id(k.public_key()): k.public_key() for k in auditors}
    body = _candidate_body(candidate, independent_prior_head,
                           independent_prior_count, independent_source,
                           trusted_custodians, roster)
    signatures = {public_id(key.public_key()): base64.b64encode(
        key.sign(serialize(body))).decode("ascii") for key in auditors}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_TICKET_BYTES:
        raise EvidenceRejected("recovery ticket oversized")
    return raw


def verify_ticket(raw: bytes, independent_ticket_digest: str,
                  candidate: bytes, independent_prior_head: str,
                  independent_prior_count: int, independent_source: dict,
                  trusted_custodians: dict[str, Ed25519PublicKey],
                  trusted_auditors: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_ticket_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_TICKET_BYTES
            or digest(raw) != independent_ticket_digest):
        raise EvidenceRejected("recovery ticket missing independently trusted pin")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical signed recovery ticket")
    body = _candidate_body(candidate, independent_prior_head,
                           independent_prior_count, independent_source,
                           trusted_custodians, trusted_auditors)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("signed recovery ticket binds another candidate")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(trusted_auditors):
        raise EvidenceRejected("recovery ticket independent auditor quorum incomplete")
    for identity, key in trusted_auditors.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text Ed25519 signature")
            signature = base64.b64decode(encoded, validate=True)
            if (len(signature) != 64
                    or base64.b64encode(signature).decode("ascii") != encoded):
                raise ValueError("noncanonical Ed25519 recovery signature")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged recovery auditor approval") from exc
    return {"status": "VERIFIED_PINNED_RECOVERY_TICKET",
            "ticket_digest": independent_ticket_digest,
            "candidate_digest": body["candidate_digest"],
            "prior_head": independent_prior_head,
            "prior_count": independent_prior_count,
            "decision": "HOLD", "authorization": "DENY"}


def inspect_recovery(path: Path, ticket: bytes, independent_ticket_digest: str,
                     candidate: bytes, independent_prior_head: str,
                     independent_prior_count: int, independent_prior_sources: list[dict],
                     independent_source: dict,
                     trusted_custodians: dict[str, Ed25519PublicKey],
                     trusted_auditors: dict[str, Ed25519PublicKey]) -> dict:
    """Non-mutating snapshot inspection. No retry, insert or trust activation."""
    checked = verify_ticket(
        ticket, independent_ticket_digest, candidate,
        independent_prior_head, independent_prior_count, independent_source,
        trusted_custodians, trusted_auditors)
    if (type(independent_prior_sources) is not list
            or len(independent_prior_sources) != independent_prior_count
            or not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DATABASE_BYTES):
        raise EvidenceRejected("original recovery ledger or independent history missing")
    # Do not silently roll forward or recover a partial SQLite journal in a
    # read-only protocol: quarantine the uncertainty for external inspection.
    for suffix in ("-journal", "-wal", "-shm"):
        if Path(str(path) + suffix).exists():
            raise EvidenceRejected("unsettled SQLite sidecar requires separate forensic recovery")
    uri = "file:" + quote(str(path.absolute()), safe="/") + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as con:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            row_count = con.execute(
                "SELECT COUNT(*) FROM comparison_receipts").fetchone()[0]
            if row_count == independent_prior_count:
                verified = _replay(con, independent_prior_head,
                                   independent_prior_count, independent_prior_sources,
                                   trusted_custodians)
                classification = "PREPARED_NOT_COMMITTED_NO_RETRY"
            elif row_count == independent_prior_count + 1:
                verified = _replay(
                    con, digest(candidate), independent_prior_count + 1,
                    [*independent_prior_sources, independent_source],
                    trusted_custodians)
                final = _rows(con)[-1]
                if final[0] != independent_prior_count + 1 or final[-1] != candidate:
                    raise EvidenceRejected("committed recovery receipt is not exact candidate")
                classification = "EXACT_CANDIDATE_COMMITTED_NO_REISSUE"
            else:
                raise EvidenceRejected("unexpected local receipt state after interruption")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("SQLite recovery inspection failed closed") from exc
    return {"status": "VERIFIED_PINNED_READ_ONLY_COMMIT_RECOVERY",
            "classification": classification,
            "observed_count": verified["entries"],
            "observed_head": verified["latest_digest"],
            "ticket_digest": checked["ticket_digest"],
            "candidate_digest": checked["candidate_digest"],
            "decision": "HOLD", "authorization": "DENY"}
