"""PALACO Bluetooth v11.5: pinned epoch-scoped historical custody verification.

The caller supplies all historical public keys and transition approvals from an
independent trust source. A separately retained epoch-registry SHA-256 binds exact
cycle boundaries, roster digests, and signed transition digests. Earlier events
are verified against their original epoch, NEVER the currently active roster.
This is read-only and deliberately cannot activate trust roots or grant release.
GO-13 HOLD/DENY. No merge/deployment.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_v114 import (
    roster_digest, verify_transition,
)
from witness_publication_archive_receipt_custody_journal_v113 import (
    FIELDS as EVENT_FIELDS, MAX_CYCLES, MAX_EVENT_BYTES, _decode_receipts, connect,
)
from witness_publication_archive_receipt_custody_v112 import (
    inventory, verify as verify_custody,
)
from witness_publication_archive_receipt_segmented_v111 import inspect as verify_archive

VERSION = "PALACO-BT-CI-CUSTODY-HISTORICAL-EPOCH-REGISTRY-V1"
MAX_EPOCHS = 64
EPOCH_FIELDS = {"start_cycle", "revision", "custodians", "transition",
                "transition_digest", "old_governor", "new_governor"}


def _registry(epochs: list[dict], expected_cycles: int) -> tuple[list[dict], str]:
    if (type(epochs) is not list or not 1 <= len(epochs) <= MAX_EPOCHS
            or type(expected_cycles) is not int
            or not 0 <= expected_cycles <= MAX_CYCLES):
        raise EvidenceRejected("invalid independent epoch registry dimensions")
    descriptors = []
    previous_roster = None
    for index, epoch in enumerate(epochs):
        if type(epoch) is not dict or set(epoch) != EPOCH_FIELDS:
            raise EvidenceRejected("epoch shape invalid")
        start, revision = epoch["start_cycle"], epoch["revision"]
        if (type(start) is not int or type(revision) is not int
                or start != (1 if index == 0 else start)
                or revision != index + 1
                or (index and start <= epochs[index - 1]["start_cycle"])
                or (index and start > expected_cycles)
                or (index == 0 and start != 1)):
            raise EvidenceRejected("epoch gaps, retroactive boundaries or revision rollback")
        roster = epoch["custodians"]
        current_digest = roster_digest(roster)
        if index == 0:
            if (epoch["transition"] is not None
                    or epoch["transition_digest"] != ZERO
                    or epoch["old_governor"] is not None
                    or epoch["new_governor"] is not None):
                raise EvidenceRejected("genesis epoch must be externally pinned")
        else:
            raw = epoch["transition"]
            if type(raw) is not bytes:
                raise EvidenceRejected("missing signed epoch transition")
            check_hex(epoch["transition_digest"])
            verify_transition(
                raw, revision, roster_digest(previous_roster),
                previous_roster, roster, epoch["old_governor"],
                epoch["new_governor"], epoch["transition_digest"])
        descriptors.append({"revision": revision, "start_cycle": start,
                            "roster_digest": current_digest,
                            "transition_digest": epoch["transition_digest"]})
        previous_roster = roster
    body = {"version": VERSION, "expected_cycles": expected_cycles,
            "epochs": descriptors, "decision": "HOLD", "authorization": "DENY"}
    return descriptors, digest(serialize(body))


def registry_digest(epochs: list[dict], expected_cycles: int) -> str:
    """Compute a proposed pin; caller MUST store/observe it independently."""
    return _registry(epochs, expected_cycles)[1]


def inspect_epochs(journal: Path, archive: Path,
                   independently_pinned_journal_head: str,
                   independently_pinned_archive_head: str,
                   independently_pinned_epoch_registry_digest: str,
                   expected_cycles: int,
                   epochs: list[dict],
                   exporter: Ed25519PublicKey,
                   recipients: dict[str, Ed25519PublicKey]) -> dict:
    for value in (independently_pinned_journal_head,
                  independently_pinned_archive_head,
                  independently_pinned_epoch_registry_digest):
        check_hex(value)
    descriptors, candidate_digest = _registry(epochs, expected_cycles)
    if candidate_digest != independently_pinned_epoch_registry_digest:
        raise EvidenceRejected("independent epoch registry pin mismatch")
    verify_archive(archive, independently_pinned_archive_head, exporter, recipients)
    archive_root, _ = inventory(archive)
    with closing(connect(journal)) as con:
        con.execute("BEGIN")
        rows = con.execute(
            "SELECT cycle,challenge,root_sha256,previous_digest,event_digest,payload "
            "FROM custody_inspection_cycles ORDER BY cycle").fetchall()
        if len(rows) != expected_cycles:
            raise EvidenceRejected("missing or extra epoch inspection cycles")
        previous = ZERO
        epoch_index = 0
        used_challenges = set()
        for cycle_expected, (cycle, challenge, root, predecessor, event_hash, raw) in enumerate(rows, 1):
            while (epoch_index + 1 < len(epochs)
                   and cycle_expected >= epochs[epoch_index + 1]["start_cycle"]):
                epoch_index += 1
            if (type(cycle) is not int or cycle != cycle_expected
                    or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                    or predecessor != previous or digest(raw) != event_hash
                    or root != archive_root or challenge in used_challenges):
                raise EvidenceRejected("invalid historical inspection chain or duplicate challenge")
            event = strictly_parse(raw, EVENT_FIELDS)
            if (serialize(event) != raw
                    or event["version"] != "PALACO-BT-CI-INSPECTION-CYCLE-JOURNAL-V1"
                    or type(event["cycle"]) is not int or event["cycle"] != cycle
                    or event["previous_digest"] != previous
                    or event["challenge"] != challenge
                    or event["root_sha256"] != archive_root
                    or event["history_head"] != independently_pinned_archive_head
                    or event["decision"] != "HOLD"
                    or event["authorization"] != "DENY"):
                raise EvidenceRejected("noncanonical or altered historical inspection")
            check_hex(challenge)
            check_hex(event_hash)
            receipts = _decode_receipts(event["receipts_b64"])
            verify_custody(archive, receipts, challenge,
                           independently_pinned_archive_head, exporter,
                           recipients, epochs[epoch_index]["custodians"])
            used_challenges.add(challenge)
            previous = event_hash
        con.execute("COMMIT")
    if previous != independently_pinned_journal_head:
        raise EvidenceRejected("independent inspection journal rollback detected")
    return {"status": "VERIFIED_PINNED_HISTORICAL_EPOCH_INSPECTIONS",
            "cycles": expected_cycles, "epochs": len(descriptors),
            "latest_digest": previous, "epoch_registry_digest": candidate_digest,
            "decision": "HOLD", "authorization": "DENY"}
