"""PALACO Bluetooth v15.9 — independently verified received comparison-proof ledgers.

Read-only comparison of independently SHA-256-pinned v15.8 portable
comparison archives. Each received ZIP is fully reverified against the
original v15.7 history, two recipient signatures, and every nested v15.2
and v15.0 source. The authenticated SQLite register rows are compared
exactly, including signed payloads, to distinguish matching histories,
valid prefix extension and divergent successors. Do not equate differing
handoff receipt signatures with a fork.

This does not demonstrate global publication or authorize choosing a
branch, merging, release, or trust activation.
GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from contextlib import closing
from io import BytesIO
from pathlib import Path
import sqlite3
import tempfile
import zipfile

from verify_scm_ci_incident import EvidenceRejected
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_comparison_proof_handoff_v158 import (
    verify_handoff,
)

SIDE_FIELDS = {"raw", "independent_bundle_digest",
               "independent_database_digest", "independent_head",
               "independent_count", "original_proofs",
               "trusted_archivists", "trusted_recipients", "nonce"}
ROW_QUERY = ("SELECT sequence,event_digest,proof_digest,"
             "archive_pair_digest,nonce,payload FROM comparison_history_proofs "
             "ORDER BY sequence")


def _verified_rows(side: dict) -> tuple[dict, list[tuple]]:
    if type(side) is not dict or set(side) != SIDE_FIELDS:
        raise EvidenceRejected("full independently pinned comparison archive required")
    checked = verify_handoff(**side)
    if (checked["status"] != "VERIFIED_PINNED_PORTABLE_COMPARISON_HISTORY_HANDOFF"
            or checked["decision"] != "HOLD"
            or checked["authorization"] != "DENY"
            or checked["bundle_digest"] != side["independent_bundle_digest"]
            or checked["database_digest"] != side["independent_database_digest"]
            or checked["entries"] != side["independent_count"]
            or checked["latest_digest"] != side["independent_head"]):
        raise EvidenceRejected("original portable comparison archive did not verify")
    # Only use a known, authenticated member of the fully reverified ZIP.
    # No extraction of attacker-defined paths and no active database writes.
    try:
        with zipfile.ZipFile(BytesIO(side["raw"]), "r") as archive:
            db = archive.read("comparison-proof-ledger.sqlite")
    except (OSError, KeyError, ValueError, RuntimeError,
            EOFError, zipfile.BadZipFile) as exc:
        raise EvidenceRejected("verified comparison database member missing") from exc
    if digest(db) != side["independent_database_digest"]:
        raise EvidenceRejected("original comparison SQLite digest mismatch")
    with tempfile.TemporaryDirectory(prefix="palaco-v159-") as directory:
        path = Path(directory) / "comparison-proof-ledger.sqlite"
        path.write_bytes(db)
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
                con.execute("PRAGMA query_only=ON")
                con.execute("BEGIN")
                rows = con.execute(ROW_QUERY).fetchall()
                con.execute("COMMIT")
        except sqlite3.Error as exc:
            raise EvidenceRejected("verified comparison database rows unreadable") from exc
    if (len(rows) != checked["entries"]
            or (rows[-1][1] if rows else ZERO) != checked["latest_digest"]):
        raise EvidenceRejected("source rows do not match independently verified high-water")
    return checked, rows


def compare_received_histories(first: dict, second: dict) -> dict:
    """Revalidate both full original source histories, then classify."""
    a, left = _verified_rows(first)
    b, right = _verified_rows(second)
    shared = 0
    for earlier, later in zip(left, right):
        if earlier != later:
            break
        shared += 1
    if shared == len(left) == len(right):
        classification = "MATCHING_VERIFIED_COMPARISON_PROOF_LEDGERS"
    elif shared == min(len(left), len(right)):
        classification = "VERIFIED_COMPARISON_PROOF_LEDGER_PREFIX_EXTENSION"
    else:
        if left[shared][0] != shared + 1 or right[shared][0] != shared + 1:
            raise EvidenceRejected("divergent historical successor sequence invalid")
        classification = "CONFLICTING_VERIFIED_COMPARISON_PROOF_LEDGER_SUCCESSORS"
    return {
        "status": "INDEPENDENTLY_REPLAYED_RECEIVED_COMPARISON_PROOF_LEDGERS",
        "classification": classification,
        "shared_events": shared,
        "shared_head": left[shared - 1][1] if shared else ZERO,
        "first_count": len(left), "second_count": len(right),
        "first_head": a["latest_digest"], "second_head": b["latest_digest"],
        "first_bundle_digest": a["bundle_digest"],
        "second_bundle_digest": b["bundle_digest"],
        "first_database_digest": a["database_digest"],
        "second_database_digest": b["database_digest"],
        "decision": "HOLD", "authorization": "DENY",
    }
