"""PALACO Bluetooth v15.1 — independent received fork-incident register comparison.

Both v15.0 portable incident archive handoffs are reverified in full (two
recipient receipts, separately pinned archive and original SQLite database,
all v14.9 incident records and their independently anchored signed source
branches). Comparing exact independently verified row tuples, not just
self-asserted manifest heads, distinguishes matching history, strict
prefix extension and divergent signed successor events. Divergence is a
verified local historical fork observation, NOT proof of a globally
published equivocation. No received database is installed or modified.
GO-13 DRAFT/HOLD/DENY. No merge or deployment.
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
from witness_publication_archive_receipt_checkpoint_fork_handoff_v150 import (
    verify_handoff,
)

SIDE_FIELDS = {"raw", "independently_pinned_bundle_digest",
               "independently_pinned_head", "independently_pinned_count",
               "independently_pinned_database_digest", "original_incidents",
               "trusted_archivists", "trusted_recipients", "nonce"}
ROW_QUERY = ("SELECT sequence,record_digest,incident_digest,"
             "fork_pair_digest,nonce,payload FROM checkpoint_fork_incidents "
             "ORDER BY sequence")


def _verified_rows(side: dict) -> tuple[dict, list[tuple]]:
    if type(side) is not dict or set(side) != SIDE_FIELDS:
        raise EvidenceRejected("full independently pinned received incident archive required")
    result = verify_handoff(**side)
    if (result["status"] != "VERIFIED_PINNED_PORTABLE_FORK_INCIDENT_HANDOFF"
            or result["decision"] != "HOLD"
            or result["authorization"] != "DENY"
            or result["bundle_digest"] != side["independently_pinned_bundle_digest"]
            or result["entries"] != side["independently_pinned_count"]
            or result["latest_digest"] != side["independently_pinned_head"]):
        raise EvidenceRejected("received historical incident archive not independently verified")
    # Original ZIP was fully checked before we read this member. A temporary
    # SQLite copy prevents mutation of a received archive or active ledger.
    with zipfile.ZipFile(BytesIO(side["raw"]), "r") as archive:
        db = archive.read("fork-incidents.sqlite")
    if digest(db) != side["independently_pinned_database_digest"]:
        raise EvidenceRejected("original received database digest mismatch")
    with tempfile.TemporaryDirectory(prefix="palaco-v151-") as directory:
        path = Path(directory) / "fork-incidents.sqlite"
        path.write_bytes(db)
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
                con.execute("PRAGMA query_only=ON")
                con.execute("BEGIN")
                rows = con.execute(ROW_QUERY).fetchall()
                con.execute("COMMIT")
        except sqlite3.Error as exc:
            raise EvidenceRejected("received signed incident history unreadable") from exc
    if len(rows) != result["entries"]:
        raise EvidenceRejected("original received incident count changed")
    if (rows[-1][1] if rows else ZERO) != result["latest_digest"]:
        raise EvidenceRejected("received incident history high-water does not match last row")
    return result, rows


def compare_received_histories(first: dict, second: dict) -> dict:
    """Fully independent replay precedes classification of conflicting views."""
    a, left = _verified_rows(first)
    b, right = _verified_rows(second)
    shared = 0
    for earlier, later in zip(left, right):
        if earlier != later:
            break
        shared += 1
    if shared == len(left) == len(right):
        classification = "MATCHING_VERIFIED_INCIDENT_REGISTERS"
    elif shared == min(len(left), len(right)):
        classification = "VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION"
    else:
        # The exact shared row prefix is the independently verified common
        # predecessor; at 0 rows this is the genesis ZERO anchor.
        predecessor = left[shared - 1][1] if shared else ZERO
        for row in (left[shared], right[shared]):
            if row[0] != shared + 1:
                raise EvidenceRejected("historical fork successor sequence mismatch")
        classification = "CONFLICTING_VERIFIED_INCIDENT_REGISTER_SUCCESSORS"
    return {
        "status": "INDEPENDENTLY_REPLAYED_RECEIVED_INCIDENT_REGISTERS",
        "classification": classification,
        "shared_events": shared,
        "first_count": len(left), "second_count": len(right),
        "first_head": a["latest_digest"], "second_head": b["latest_digest"],
        "first_bundle_digest": a["bundle_digest"],
        "second_bundle_digest": b["bundle_digest"],
        "shared_head": left[shared - 1][1] if shared else ZERO,
        "decision": "HOLD", "authorization": "DENY",
    }
