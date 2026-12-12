"""PALACO Bluetooth v13.7 — independently pinned complete historical signer report.

Binds v13.5 actual checkpoint/receipt signatures and v13.6 actual
old/new transition governor signatures into a single closed inventory.
Independent verification MUST rerun the full v13.6 -> v13.5 -> v13.4 ->
v13.2 historical proof chain; neither a standalone report nor a pair of
roster entries proves anything without original cryptographic signatures.
Exact source, role, signature and claim digests are tied to two active,
distinct governance attestors. This is informational HOLD/DENY only.
"""
from __future__ import annotations

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
from witness_publication_archive_receipt_actual_signatures_v135 import (
    FIELDS as PARTICIPATION_FIELDS,
)
from witness_publication_archive_receipt_epoch_governor_signatures_v136 import (
    FIELDS as GOVERNOR_FIELDS, verify_attestation,
)
from witness_publication_archive_receipt_role_coverage_v134 import _governance_roster_at_epoch

VERSION = "PALACO-BT-CI-COMPLETE-HISTORIC-SIGNER-REPORT-V1"
FIELDS = {"version", "v132_digest", "source_index", "checkpoint_digest",
          "v135_digest", "v136_digest", "signers", "governor_ids",
          "decision", "authorization", "signatures"}
MAX_BYTES = 32768
MAX_SIGNERS = 256


def _inventory(actual_participation: bytes,
               actual_governors: bytes) -> tuple[dict, list[dict]]:
    if (type(actual_participation) is not bytes
            or type(actual_governors) is not bytes):
        raise EvidenceRejected("signed historic source manifests missing")
    first = strictly_parse(actual_participation, PARTICIPATION_FIELDS)
    second = strictly_parse(actual_governors, GOVERNOR_FIELDS)
    if serialize(first) != actual_participation or serialize(second) != actual_governors:
        raise EvidenceRejected("noncanonical historical signer proof material")
    if (first["source_index"] != second["source_index"]
            or first["checkpoint_digest"] != second["archive_checkpoint_digest"]
            or first["v132_digest"] != second["v132_digest"]
            or second["participation_digest"] != digest(actual_participation)
            or first["decision"] != "HOLD" or second["decision"] != "HOLD"
            or first["authorization"] != "DENY" or second["authorization"] != "DENY"):
        raise EvidenceRejected("historical participation/transition source mismatch")
    if (type(first["participation"]) is not list
            or type(second["transitions"]) is not list
            or not first["participation"] or not second["transitions"]
            or len(first["participation"]) + len(second["transitions"]) > MAX_SIGNERS):
        raise EvidenceRejected("historical signer inventory empty or too large")
    result = []
    used = set()
    for entry in first["participation"]:
        if (type(entry) is not dict
                or set(entry) != {"role", "key_id", "signature_digest"}
                or entry["role"] not in ("checkpoint_custodians", "receipt_custodians")):
            raise EvidenceRejected("unsupported actual checkpoint/receipt role")
        name = "custody:" + entry["role"] + ":" + entry["key_id"]
        check_hex(entry["signature_digest"])
        if name in used:
            raise EvidenceRejected("duplicate historical custody signature")
        used.add(name)
        result.append({"kind": "checkpoint_or_receipt", "role": entry["role"],
                       "key_id": entry["key_id"], "claim_digest": first["checkpoint_digest"],
                       "signature_digest": entry["signature_digest"]})
    for entry in second["transitions"]:
        if (type(entry) is not dict
                or set(entry) != {"conflict_index", "claim", "claim_digest",
                                   "role", "key_id", "signature_digest"}
                or type(entry["conflict_index"]) is not int
                or entry["conflict_index"] < 1
                or entry["claim"] not in ("a", "b")
                or entry["role"] not in ("old_governor", "new_governor")):
            raise EvidenceRejected("unsupported original governor signature format")
        check_hex(entry["claim_digest"])
        check_hex(entry["signature_digest"])
        name = ("epoch:" + str(entry["conflict_index"]) + ":" +
                entry["claim"] + ":" + entry["role"])
        if name in used:
            raise EvidenceRejected("duplicate original epoch governor signature")
        used.add(name)
        result.append({"kind": "epoch_transition", "role": entry["role"],
                       "key_id": entry["key_id"],
                       "claim_digest": entry["claim_digest"],
                       "signature_digest": entry["signature_digest"]})
    return first, sorted(result, key=lambda x: (
        x["kind"], x["role"], x["claim_digest"], x["key_id"], x["signature_digest"]))


def _body(participation: bytes, governor_evidence: bytes,
          signers: dict[str, Ed25519PublicKey]) -> dict:
    first, inventory = _inventory(participation, governor_evidence)
    if (type(signers) is not dict or len(signers) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in signers.items())):
        raise EvidenceRejected("two distinct historic report governors required")
    return {"version": VERSION, "v132_digest": first["v132_digest"],
            "source_index": first["source_index"],
            "checkpoint_digest": first["checkpoint_digest"],
            "v135_digest": digest(participation),
            "v136_digest": digest(governor_evidence),
            "signers": inventory, "governor_ids": sorted(signers),
            "decision": "HOLD", "authorization": "DENY"}


def create_report(participation: bytes, governor_evidence: bytes,
                  signers: tuple[Ed25519PrivateKey,
                                 Ed25519PrivateKey]) -> bytes:
    if type(signers) is not tuple or len(signers) != 2:
        raise EvidenceRejected("dual-signed historical report mandatory")
    approved = {public_id(k.public_key()): k.public_key() for k in signers}
    body = _body(participation, governor_evidence, approved)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in signers}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_BYTES:
        raise EvidenceRejected("historical signer report oversized")
    return raw


def verify_report(raw: bytes, independently_pinned_report_digest: str,
                  participation: bytes, independently_pinned_v135_digest: str,
                  governor_evidence: bytes, independently_pinned_v136_digest: str,
                  v136_verification_args: dict,
                  v132_zip: bytes,
                  trusted_genesis: dict[str, Ed25519PublicKey],
                  pinned_genesis_digest: str,
                  pinned_transition_head: str,
                  pinned_transition_count: int) -> dict:
    for value in (independently_pinned_report_digest,
                  independently_pinned_v135_digest,
                  independently_pinned_v136_digest):
        check_hex(value)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_BYTES
            or digest(raw) != independently_pinned_report_digest
            or digest(participation) != independently_pinned_v135_digest
            or digest(governor_evidence) != independently_pinned_v136_digest):
        raise EvidenceRejected("historical signer report or original evidence unpinned")
    if (type(v136_verification_args) is not dict
            or any(field in v136_verification_args for field in
                   ("raw", "independent_attestation_digest", "participation",
                    "independent_participation_digest", "v132_zip",
                    "trusted_genesis", "pinned_genesis_digest",
                    "pinned_transition_head", "pinned_transition_count"))):
        raise EvidenceRejected("unsafe nested original governor proof arguments")
    previous = verify_attestation(
        governor_evidence, independently_pinned_v136_digest,
        participation, independently_pinned_v135_digest,
        v132_zip=v132_zip, trusted_genesis=trusted_genesis,
        pinned_genesis_digest=pinned_genesis_digest,
        pinned_transition_head=pinned_transition_head,
        pinned_transition_count=pinned_transition_count,
        **v136_verification_args)
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw or previous["authorization"] != "DENY":
        raise EvidenceRejected("invalid historical signer proof chain")
    first, _ = _inventory(participation, governor_evidence)
    epoch = first["source_index"] + 1
    current = _governance_roster_at_epoch(
        v132_zip, trusted_genesis, pinned_genesis_digest,
        pinned_transition_head, pinned_transition_count, epoch)
    signatures = doc["signatures"]
    if type(signatures) is not dict or len(signatures) != 2:
        raise EvidenceRejected("historical signer report quorum missing")
    approved = {}
    for identity in signatures:
        if type(identity) is not str or identity not in current:
            raise EvidenceRejected("unapproved historical report signer")
        approved[identity] = current[identity]
    body = _body(participation, governor_evidence, approved)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("historic report does not match actual source signatures")
    for identity, key in approved.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature representation")
            signature = base64.b64decode(encoded, validate=True)
            if len(signature) != 64:
                raise ValueError("wrong Ed25519 signature size")
            key.verify(signature, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged historical signer report approval") from exc
    return {"status": "VERIFIED_PINNED_COMPLETE_HISTORICAL_SIGNER_REPORT",
            "source_index": first["source_index"],
            "signatures": len(body["signers"]),
            "v132_digest": body["v132_digest"],
            "report_digest": independently_pinned_report_digest,
            "decision": "HOLD", "authorization": "DENY"}
