"""PALACO Bluetooth v12.2: independently pinned historic checkpoint-witness epochs.

Read-only verifier: replays v12.1 succession events with the exact Ed25519
witness roster active for each historical sequence. A separately pinned
registry digest binds monotonically ordered epoch boundaries and the original
v11.4 double-governor signed rotation evidence. No automatic trust activation,
revocation, recovery, release or production authority. GO-13 HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_checkpoint_v114 import (
    roster_digest, verify_transition,
)
from witness_publication_archive_receipt_anchor_checkpoint_v120 import (
    FIELDS as CHECKPOINT_FIELDS,
)
from witness_publication_archive_receipt_checkpoint_succession_v121 import (
    FIELDS as EVENT_FIELDS, MAX_ENTRIES, MAX_EVENT_BYTES, connect,
    _source, _event, _verify_receipts,
)

VERSION = "PALACO-BT-CI-RECOVERY-CHECKPOINT-WITNESS-EPOCH-V1"
MAX_EPOCHS = 64
EPOCH_FIELDS = {"start_sequence", "revision", "witnesses",
                "transition", "transition_digest",
                "old_governor", "new_governor"}


def _registry(epochs: list[dict], expected_entries: int) -> tuple[list[dict], str]:
    if (type(epochs) is not list or not 1 <= len(epochs) <= MAX_EPOCHS
            or type(expected_entries) is not int
            or not 0 <= expected_entries <= MAX_ENTRIES):
        raise EvidenceRejected("invalid historical witness-epoch bounds")
    descriptors = []
    previous_roster = None
    for index, epoch in enumerate(epochs):
        if type(epoch) is not dict or set(epoch) != EPOCH_FIELDS:
            raise EvidenceRejected("invalid witness-epoch descriptor")
        start, revision = epoch["start_sequence"], epoch["revision"]
        if (type(start) is not int or type(revision) is not int
                or revision != index + 1
                or start != (1 if index == 0 else start)
                or (index and start <= epochs[index-1]["start_sequence"])
                or (index and start > expected_entries)
                or (index == 0 and start != 1)):
            raise EvidenceRejected("witness epoch boundaries or revisions are invalid")
        roster = epoch["witnesses"]
        current = roster_digest(roster)
        if index == 0:
            if (epoch["transition"] is not None
                    or epoch["transition_digest"] != ZERO
                    or epoch["old_governor"] is not None
                    or epoch["new_governor"] is not None):
                raise EvidenceRejected("genesis witness epoch requires independent root")
        else:
            raw = epoch["transition"]
            if type(raw) is not bytes:
                raise EvidenceRejected("missing signed historic witness transition")
            check_hex(epoch["transition_digest"])
            verify_transition(
                raw, revision, roster_digest(previous_roster),
                previous_roster, roster, epoch["old_governor"],
                epoch["new_governor"], epoch["transition_digest"])
        descriptors.append({"revision": revision, "start_sequence": start,
                            "roster_digest": current,
                            "transition_digest": epoch["transition_digest"]})
        previous_roster = roster
    body = {"version": VERSION, "expected_entries": expected_entries,
            "epochs": descriptors, "decision": "HOLD", "authorization": "DENY"}
    return descriptors, digest(serialize(body))


def registry_digest(epochs: list[dict], expected_entries: int) -> str:
    """Proposed digest only: NEVER self-promote to an independent trust pin."""
    return _registry(epochs, expected_entries)[1]


def inspect_epochs(journal: Path, independently_pinned_head: str,
                   independently_pinned_epoch_registry: str,
                   expected_entries: int, epochs: list[dict],
                   historical_sources: list[dict]) -> dict:
    check_hex(independently_pinned_head)
    check_hex(independently_pinned_epoch_registry)
    descriptors, candidate = _registry(epochs, expected_entries)
    if candidate != independently_pinned_epoch_registry:
        raise EvidenceRejected("historic witness registry rollback or replacement")
    if type(historical_sources) is not list or len(historical_sources) != expected_entries:
        raise EvidenceRejected("independent historic checkpoint evidence incomplete")
    with closing(connect(journal)) as con:
        con.execute("BEGIN")
        rows = con.execute(
            "SELECT sequence,checkpoint_digest,event_digest,payload "
            "FROM checkpoint_succession ORDER BY sequence").fetchall()
        if len(rows) != expected_entries:
            raise EvidenceRejected("missing or unexpected checkpoint succession event")
        previous_event = ZERO
        previous_checkpoint = ZERO
        previous_attempts = -1
        initial_anchor = None
        epoch_index = 0
        for seq, (number, checkpoint_hash, event_hash, raw) in enumerate(rows, 1):
            while (epoch_index + 1 < len(epochs)
                   and seq >= epochs[epoch_index + 1]["start_sequence"]):
                epoch_index += 1
            if (type(number) is not int or number != seq
                    or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                    or digest(raw) != event_hash):
                raise EvidenceRejected("checkpoint succession gap or modification")
            check_hex(checkpoint_hash)
            source = historical_sources[seq - 1]
            _source({**source, "witnesses": epochs[epoch_index]["witnesses"]},
                    previous_checkpoint, checkpoint_hash)
            anchor = source["initial_anchor"]
            if initial_anchor is None:
                initial_anchor = anchor
            elif initial_anchor != anchor:
                raise EvidenceRejected("checkpoint succession changed origin anchor")
            doc = strictly_parse(raw, EVENT_FIELDS)
            if serialize(doc) != raw or type(doc["witness_receipts"]) is not list:
                raise EvidenceRejected("noncanonical historical succession event")
            receipts = []
            for value in doc["witness_receipts"]:
                if type(value) is not str:
                    raise EvidenceRejected("witness receipt encoding invalid")
                try:
                    receipts.append(base64.b64decode(value, validate=True))
                except (ValueError, TypeError, binascii.Error) as exc:
                    raise EvidenceRejected("invalid witness receipt base64") from exc
            _verify_receipts(receipts, seq, previous_event, checkpoint_hash,
                             epochs[epoch_index]["witnesses"])
            if [base64.b64encode(value).decode("ascii") for value in receipts] != doc["witness_receipts"]:
                raise EvidenceRejected("noncanonical historical receipt encoding")
            attempts = strictly_parse(source["checkpoint"], CHECKPOINT_FIELDS)["sequence"]
            if (attempts <= previous_attempts
                    or doc != _event(seq, previous_event, checkpoint_hash,
                                     previous_checkpoint, attempts, doc["witness_receipts"])
                    or doc["checkpoint_digest"] != checkpoint_hash):
                raise EvidenceRejected("unapproved historical checkpoint or fork")
            previous_event, previous_checkpoint, previous_attempts = (
                event_hash, checkpoint_hash, attempts)
        con.execute("COMMIT")
    if previous_event != independently_pinned_head:
        raise EvidenceRejected("independent historical succession high-water mismatch")
    return {"status": "VERIFIED_PINNED_HISTORIC_WITNESS_EPOCH_SUCCESSION",
            "entries": expected_entries, "epochs": len(descriptors),
            "latest_digest": previous_event,
            "latest_checkpoint": previous_checkpoint,
            "epoch_registry_digest": candidate,
            "decision": "HOLD", "authorization": "DENY"}
