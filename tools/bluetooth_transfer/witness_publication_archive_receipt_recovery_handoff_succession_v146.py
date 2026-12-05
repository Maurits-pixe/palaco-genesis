"""PALACO Bluetooth v14.6 — independently pinned checkpoint succession proof.

A bounded history of complete v14.5 source snapshots is replayed IN FULL.
Each checkpoint has its own independent SHA-256 pin, v14.4 predecessor and
successor pins and two signed original recipient acknowledgements. Sequential
transfers must match exact previous next-head/count/database hash and the
next step's previous head/count/database hash. Two independently trusted
succession witnesses sign one canonical manifest containing each original
checkpoint digest and the exact externally anchored final head/count.

The verifier never relies solely on manifest claims: it re-runs every v14.5
cryptographic verification and requires an external SHA-256 pin of the final
signed manifest. A replayed locally-computed pin is not external trust.
This is a nonmutating audit proof, not an installed root or authorization.
GO-13 HOLD/DENY. Draft only.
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
from witness_publication_archive_receipt_recovery_handoff_checkpoint_v145 import (
    verify_checkpoint,
)

VERSION = "PALACO-BT-CI-RECOVERY-REGISTRY-CHECKPOINT-SUCCESSION-V1"
FIELDS = {"version", "genesis_head", "genesis_count", "genesis_database_digest",
          "terminal_head", "terminal_count", "terminal_database_digest",
          "checkpoints", "witness_ids", "decision", "authorization", "signatures"}
MAX_PROOF = 65536
MAX_CHAIN = 128
STEP_FIELDS = {"raw", "independent_checkpoint_digest", "prior_path", "next_path",
               "prior_database_digest", "next_database_digest",
               "prior_head", "next_head", "prior_count", "next_count",
               "prior_sources", "next_sources", "trusted_archivists",
               "nonce", "independently_trusted_recipients"}


def _witnesses(keys: dict[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    if (type(keys) is not dict or len(keys) != 2 or any(
            type(identity) is not str
            or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in keys.items())):
        raise EvidenceRejected("two distinct independently trusted succession witnesses required")
    return keys


def _replay(steps: list[dict], externally_pinned_genesis: dict,
            externally_pinned_terminal: dict) -> dict:
    if (type(steps) is not list or not 1 <= len(steps) <= MAX_CHAIN
            or type(externally_pinned_genesis) is not dict
            or type(externally_pinned_terminal) is not dict
            or set(externally_pinned_genesis) != {"head", "count", "database_digest"}
            or set(externally_pinned_terminal) != {"head", "count", "database_digest"}):
        raise EvidenceRejected("independent origin and terminal pins are required")
    for item in (externally_pinned_genesis, externally_pinned_terminal):
        check_hex(item["head"])
        check_hex(item["database_digest"])
        if type(item["count"]) is not int or item["count"] < 0:
            raise EvidenceRejected("invalid independent history count")
    entries = []
    previous = None
    seen = set()
    for i, step in enumerate(steps):
        if type(step) is not dict or set(step) != STEP_FIELDS:
            raise EvidenceRejected("incomplete exact original checkpoint transfer inputs")
        raw = step["raw"]
        pin = step["independent_checkpoint_digest"]
        if type(raw) is not bytes:
            raise EvidenceRejected("checkpoint proof bytes missing")
        check_hex(pin)
        if digest(raw) != pin or pin in seen:
            raise EvidenceRejected("unanchored or repeated checkpoint proof")
        seen.add(pin)
        checked = verify_checkpoint(**step)
        if (checked["status"] != "VERIFIED_PINNED_DUAL_RECIPIENT_RECOVERY_REGISTRY_CHECKPOINT"
                or checked["decision"] != "HOLD"
                or checked["authorization"] != "DENY"
                or checked["checkpoint_digest"] != pin):
            raise EvidenceRejected("checkpoint predecessor/signatures not verified")
        first = {
            "head": step["prior_head"],
            "count": step["prior_count"],
            "database_digest": step["prior_database_digest"]}
        last = {
            "head": step["next_head"],
            "count": step["next_count"],
            "database_digest": step["next_database_digest"]}
        if i == 0:
            if first != externally_pinned_genesis:
                raise EvidenceRejected("checkpoint chain genesis disagrees with independently pinned origin")
        elif first != previous:
            raise EvidenceRejected("checkpoint succession continuity mismatch")
        if (type(last["count"]) is not int
                or last["count"] != first["count"] + 1):
            raise EvidenceRejected("checkpoint succession must advance by exactly one")
        previous = last
        entries.append({
            "checkpoint_digest": pin,
            "prior_head": first["head"],
            "next_head": last["head"],
            "prior_count": first["count"],
            "next_count": last["count"],
            "prior_database_digest": first["database_digest"],
            "next_database_digest": last["database_digest"]})
    if previous != externally_pinned_terminal:
        raise EvidenceRejected("historical checkpoint chain terminal anchor differs")
    if len(steps) != (externally_pinned_terminal["count"]
                     - externally_pinned_genesis["count"]):
        raise EvidenceRejected("checkpoint succession count discontinuity")
    return {
        "genesis_head": externally_pinned_genesis["head"],
        "genesis_count": externally_pinned_genesis["count"],
        "genesis_database_digest": externally_pinned_genesis["database_digest"],
        "terminal_head": externally_pinned_terminal["head"],
        "terminal_count": externally_pinned_terminal["count"],
        "terminal_database_digest": externally_pinned_terminal["database_digest"],
        "checkpoints": entries,
    }


def _body(replayed: dict, roster: dict[str, Ed25519PublicKey]) -> dict:
    _witnesses(roster)
    return {"version": VERSION, **replayed, "witness_ids": sorted(roster),
            "decision": "HOLD", "authorization": "DENY"}


def create_succession(steps: list[dict], externally_pinned_genesis: dict,
                      externally_pinned_terminal: dict,
                      witnesses: tuple[Ed25519PrivateKey,
                                       Ed25519PrivateKey]) -> bytes:
    if type(witnesses) is not tuple or len(witnesses) != 2:
        raise EvidenceRejected("two signed succession attestations mandatory")
    roster = {public_id(k.public_key()): k.public_key() for k in witnesses}
    body = _body(_replay(steps, externally_pinned_genesis,
                         externally_pinned_terminal), roster)
    signatures = {public_id(key.public_key()):
                  base64.b64encode(key.sign(serialize(body))).decode("ascii")
                  for key in witnesses}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_PROOF:
        raise EvidenceRejected("signed succession archive too large")
    return raw


def verify_succession(raw: bytes, independent_succession_digest: str,
                      steps: list[dict], externally_pinned_genesis: dict,
                      externally_pinned_terminal: dict,
                      independently_trusted_witnesses: dict[str, Ed25519PublicKey]) -> dict:
    check_hex(independent_succession_digest)
    if (type(raw) is not bytes or not raw or len(raw) > MAX_PROOF
            or digest(raw) != independent_succession_digest):
        raise EvidenceRejected("signed succession history not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical historical succession proof")
    body = _body(_replay(steps, externally_pinned_genesis,
                         externally_pinned_terminal), independently_trusted_witnesses)
    if {key: value for key, value in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("succession manifest differs from original verified checkpoint history")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(independently_trusted_witnesses):
        raise EvidenceRejected("missing independent checkpoint succession witness")
    for identity, key in independently_trusted_witnesses.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("invalid signature representation")
            binary = base64.b64decode(encoded, validate=True)
            if (len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded):
                raise ValueError("noncanonical witness signature")
            key.verify(binary, serialize(body))
        except (ValueError, TypeError, binascii.Error, InvalidSignature) as exc:
            raise EvidenceRejected("forged checkpoint succession witness signature") from exc
    return {"status": "VERIFIED_PINNED_RECOVERY_CHECKPOINT_SUCCESSION",
            "checkpoints": len(body["checkpoints"]),
            "genesis_head": body["genesis_head"],
            "terminal_head": body["terminal_head"],
            "terminal_count": body["terminal_count"],
            "succession_digest": independent_succession_digest,
            "decision": "HOLD", "authorization": "DENY"}
