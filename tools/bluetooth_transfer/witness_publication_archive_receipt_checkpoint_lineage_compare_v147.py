"""PALACO Bluetooth v14.7 — independently verified checkpoint lineage forks.

Two complete, independently pinned and dual-witness signed v14.6
checkpoint succession records are each replayed from their original v14.5
SQLite transfer snapshots, original signed v14.4 handoffs and original
trusted signers. Only then may a common-genesis divergence be described as
conflicting verified historical successor views. Distinct genesis anchors
are INCOMPARABLE, not silently classified as malicious equivocation.
Identical original checkpoint histories with differently signed v14.6
witness attestations are MATCHING, not a split view.

This is read-only comparison. Neither a fork classification nor a matching
result is a remote publication witness or an authorization.
GO-13 HOLD/DENY. Draft only.
"""
from __future__ import annotations

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import strictly_parse, serialize
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_recovery_handoff_succession_v146 import (
    FIELDS as SUCCESSION_FIELDS, verify_succession,
)

SIDE_FIELDS = {"raw", "independent_succession_digest", "steps",
               "externally_pinned_genesis", "externally_pinned_terminal",
               "independently_trusted_witnesses"}


def _side(source: dict) -> dict:
    if type(source) is not dict or set(source) != SIDE_FIELDS:
        raise EvidenceRejected("full independent original checkpoint chain required")
    checked = verify_succession(**source)
    if (checked["status"] != "VERIFIED_PINNED_RECOVERY_CHECKPOINT_SUCCESSION"
            or checked["authorization"] != "DENY"
            or checked["decision"] != "HOLD"
            or checked["succession_digest"] != source["independent_succession_digest"]):
        raise EvidenceRejected("unverified signed original succession history")
    doc = strictly_parse(source["raw"], SUCCESSION_FIELDS)
    if serialize(doc) != source["raw"]:
        raise EvidenceRejected("noncanonical signed original checkpoint chain")
    if (doc["genesis_head"] != checked["genesis_head"]
            or doc["terminal_head"] != checked["terminal_head"]
            or doc["terminal_count"] != checked["terminal_count"]):
        raise EvidenceRejected("original checkpoint verification mismatch")
    return {"checked": checked, "doc": doc}


def compare_verified_lineages(first: dict, second: dict) -> dict:
    """Revalidate both chains in full before any fork classification."""
    a = _side(first)
    b = _side(second)
    x = a["doc"]
    y = b["doc"]
    origin_fields = ("genesis_head", "genesis_count", "genesis_database_digest")
    common_origin = all(x[field] == y[field] for field in origin_fields)
    if not common_origin:
        classification = "INCOMPARABLE_DISTINCT_VERIFIED_GENESIS"
        shared = 0
    else:
        shared = 0
        for left, right in zip(x["checkpoints"], y["checkpoints"]):
            if left != right:
                break
            shared += 1
        if shared == len(x["checkpoints"]) == len(y["checkpoints"]):
            classification = "MATCHING_VERIFIED_CHECKPOINT_HISTORY"
        elif shared == min(len(x["checkpoints"]), len(y["checkpoints"])):
            classification = "VERIFIED_COMMON_PREFIX_EXTENSION"
        else:
            left = x["checkpoints"][shared]
            right = y["checkpoints"][shared]
            if (left["prior_head"] != right["prior_head"]
                    or left["prior_count"] != right["prior_count"]
                    or left["prior_database_digest"] != right["prior_database_digest"]):
                raise EvidenceRejected("fork candidates do not share an exact verified predecessor")
            classification = "CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS"
    return {"status": "INDEPENDENTLY_REPLAYED_CHECKPOINT_LINEAGE_COMPARISON",
            "classification": classification,
            "shared_checkpoints": shared,
            "first_checkpoints": len(x["checkpoints"]),
            "second_checkpoints": len(y["checkpoints"]),
            "first_succession_digest": a["checked"]["succession_digest"],
            "second_succession_digest": b["checked"]["succession_digest"],
            "first_terminal_head": x["terminal_head"],
            "second_terminal_head": y["terminal_head"],
            "decision": "HOLD", "authorization": "DENY"}
