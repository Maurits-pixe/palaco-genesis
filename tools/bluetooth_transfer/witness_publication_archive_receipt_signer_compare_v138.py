"""PALACO Bluetooth v13.8: independently verified historical signer split-view comparison.

Both v13.7 reports MUST be reverified independently against their own
externally retained pins and full earlier evidence chains. A common governance
genesis, historical transition head, exact source index and shared predecessor
are necessary to call divergent histories a split view. Two reports signed
by different active attestors can have different report digests while
agreeing on every original signer and signature: those are NOT a split view.

Comparison itself issues NO new receipt, provenance pin, or authorization.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_signer_report_v137 import (
    FIELDS as REPORT_FIELDS, verify_report,
)

MAX_REPORT_BYTES = 32768
REQUIRED_INPUT = {
    "raw", "independently_pinned_report_digest", "participation",
    "independently_pinned_v135_digest", "governor_evidence",
    "independently_pinned_v136_digest", "v136_verification_args",
    "v132_zip", "trusted_genesis", "pinned_genesis_digest",
    "pinned_transition_head", "pinned_transition_count",
}


def _verify_side(side: dict) -> dict:
    if type(side) is not dict or set(side) != REQUIRED_INPUT:
        raise EvidenceRejected("independent historical signer evidence incomplete")
    raw = side["raw"]
    if type(raw) is not bytes or not raw or len(raw) > MAX_REPORT_BYTES:
        raise EvidenceRejected("invalid historic signer report bytes")
    for field in ("independently_pinned_report_digest", "pinned_genesis_digest",
                  "pinned_transition_head"):
        check_hex(side[field])
    checked = verify_report(**side)
    if (checked["status"] != "VERIFIED_PINNED_COMPLETE_HISTORICAL_SIGNER_REPORT"
            or checked["decision"] != "HOLD"
            or checked["authorization"] != "DENY"
            or checked["report_digest"] != side["independently_pinned_report_digest"]):
        raise EvidenceRejected("historical signer report not fully independently verified")
    doc = strictly_parse(raw, REPORT_FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical verified historic signer report")
    if (doc["source_index"] != checked["source_index"]
            or doc["v132_digest"] != checked["v132_digest"]
            or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
        raise EvidenceRejected("verified signer report returned inconsistent source metadata")
    return {"checked": checked, "doc": doc,
            "genesis": side["pinned_genesis_digest"],
            "head": side["pinned_transition_head"],
            "count": side["pinned_transition_count"]}


def compare_independently_verified_reports(first: dict, second: dict) -> dict:
    """Never compare solely self-declared result dictionaries or report hashes."""
    a = _verify_side(first)
    b = _verify_side(second)
    da, db = a["doc"], b["doc"]
    if (a["genesis"] != b["genesis"]
            or a["head"] != b["head"]
            or a["count"] != b["count"]
            or da["source_index"] != db["source_index"]):
        classification = "INCOMPARABLE_INDEPENDENT_HISTORY_ROOTS"
    elif (da["checkpoint_digest"] != db["checkpoint_digest"]
          or da["v132_digest"] != db["v132_digest"]
          or da["v135_digest"] != db["v135_digest"]
          or da["v136_digest"] != db["v136_digest"]
          or da["signers"] != db["signers"]):
        classification = "DIVERGENT_VERIFIED_HISTORICAL_SIGNER_VIEWS"
    elif digest(first["raw"]) == digest(second["raw"]):
        classification = "MATCHING_VERIFIED_HISTORICAL_REPORTS"
    else:
        classification = "MATCHING_HISTORICAL_SIGNATURES_DIFFERENT_ATTESTATIONS"
    return {
        "status": "INDEPENDENTLY_REPLAYED_HISTORICAL_SIGNER_COMPARISON",
        "classification": classification,
        "first_digest": a["checked"]["report_digest"],
        "second_digest": b["checked"]["report_digest"],
        "first_source_index": da["source_index"],
        "second_source_index": db["source_index"],
        "first_signers": a["checked"]["signatures"],
        "second_signers": b["checked"]["signatures"],
        "decision": "HOLD", "authorization": "DENY",
    }
