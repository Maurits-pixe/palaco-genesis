"""v17.2 governor succession and mixed endpoint/governance history.

Read-only extension of one independently pinned v17.1 SQLite snapshot.
Both old and new governor quorums sign the exact rotation. Removed
governors cannot return. No automatic checkpoint advancement. HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, public_raw, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_endpoint_registry_v171 as durable
import witness_publication_archive_receipt_attestation_endpoint_succession_v170 as endpoint

VERSION = "PALACO-BT-CI-GOVERNOR-SUCCESSION-V1"
BRIDGE = "PALACO-BT-CI-GOVERNOR-SUCCESSION-BASE-V1"
FIELDS = {"version", "registry_id", "generation", "previous_digest",
          "old_governor_ids", "new_governors", "nonce", "decision",
          "authorization", "signatures"}


def _public_map(roster):
    return {identity: public_raw(key).hex()
            for identity, key in endpoint._roster(roster).items()}


def _decode_roster(value):
    if type(value) is not dict or len(value) != 2:
        raise EvidenceRejected("exact next governor quorum required")
    result = {}
    for identity, raw in value.items():
        check_hex(identity)
        check_hex(raw)
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw))
        if public_id(key) != identity:
            raise EvidenceRejected("governor public key identity mismatch")
        result[identity] = key
    return endpoint._roster(result)


def bridge_digest(registry_id, checkpoint_pin, generation, head):
    for pin in (registry_id, checkpoint_pin, head):
        check_hex(pin)
    if type(generation) is not int or not 0 <= generation <= endpoint.MAX_EVENTS:
        raise EvidenceRejected("invalid bridge generation")
    return digest(serialize({"version": BRIDGE, "registry_id": registry_id,
                             "checkpoint_digest": checkpoint_pin,
                             "generation": generation, "head": head,
                             "decision": "HOLD", "authorization": "DENY"}))


def _body(registry_id, generation, previous_digest, old, new, nonce):
    for pin in (registry_id, previous_digest, nonce):
        check_hex(pin)
    if type(generation) is not int or not 1 <= generation <= endpoint.MAX_EVENTS:
        raise EvidenceRejected("invalid governance generation")
    old, new = endpoint._roster(old), endpoint._roster(new)
    if set(old) == set(new):
        raise EvidenceRejected("governor rotation must change quorum")
    return {"version": VERSION, "registry_id": registry_id, "generation": generation,
            "previous_digest": previous_digest, "old_governor_ids": sorted(old),
            "new_governors": _public_map(new), "nonce": nonce,
            "decision": "HOLD", "authorization": "DENY"}


def _private_roster(keys):
    if type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in keys):
        raise EvidenceRejected("two governor private keys required per quorum")
    roster = {public_id(key.public_key()): key for key in keys}
    if len(roster) != 2:
        raise EvidenceRejected("duplicate governor signing keys")
    return roster


def sign_rotation(registry_id, generation, previous_digest, old_keys, new_keys, nonce):
    old, new = _private_roster(old_keys), _private_roster(new_keys)
    body = _body(registry_id, generation, previous_digest,
                 {i: k.public_key() for i, k in old.items()},
                 {i: k.public_key() for i, k in new.items()}, nonce)
    signatures = {i: base64.b64encode(k.sign(serialize(body))).decode("ascii")
                  for i, k in {**old, **new}.items()}
    return serialize({**body, "signatures": signatures})


def _verify_rotation(raw, doc, expected, old, new):
    if (serialize(doc) != raw or serialize({k: v for k, v in doc.items()
            if k != "signatures"}) != serialize(expected)):
        raise EvidenceRejected("governance transition binding mismatch")
    quorum = {**old, **new}
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(quorum):
        raise EvidenceRejected("both old and new governor quorums required")
    for identity, key in quorum.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text signature")
            binary = base64.b64decode(encoded, validate=True)
            if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
                raise ValueError("noncanonical signature")
            key.verify(binary, serialize(expected))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("governor succession signature invalid") from exc


def _snapshot(path, registry, checkpoint, checkpoint_pin, witnesses):
    approved = durable.verify_checkpoint(registry, checkpoint, checkpoint_pin, witnesses)
    try:
        with closing(durable._connect(path, True)) as con:
            con.execute("BEGIN")
            history = durable._history(con)
            state = endpoint.inspect(**registry, history=history,
                        independent_generation=approved["generation"],
                        independent_head=approved["head"])
            con.execute("COMMIT")
            return state, history
    except sqlite3.Error as exc:
        raise EvidenceRejected("base registry snapshot unavailable") from exc


def inspect(*, path, registry, checkpoint, checkpoint_pin, witnesses,
            extension, independent_generation, independent_head):
    """Replay the anchored base and mixed extension; never modify either."""
    base, history = _snapshot(path, registry, checkpoint, checkpoint_pin, witnesses)
    return _inspect_snapshot(base, history, registry, checkpoint_pin, witnesses,
                             extension, independent_generation, independent_head)


def _inspect_snapshot(base, history, registry, checkpoint_pin, witnesses,
                      extension, independent_generation, independent_head):
    """Internal replay of a base already verified in the caller's snapshot."""
    check_hex(independent_head)
    offset = base["generation"]
    if (type(extension) is not tuple or type(independent_generation) is not int
            or not offset <= independent_generation <= endpoint.MAX_EVENTS
            or len(extension) != independent_generation - offset):
        raise EvidenceRejected("incomplete mixed succession history")
    registry_id = base["registry_id"]
    prior = bridge_digest(registry_id, checkpoint_pin, offset, base["head"])
    active = endpoint._roster(registry["governors"])
    reserved = set(endpoint._roster(witnesses))
    seen_governors, retired_governors = set(active), set()
    current = {role: dict(base[role]) for role in endpoint.ROLES}
    retired_cert = set(base["retired_cert_pins"])
    retired_spki = set(base["retired_spki_pins"])
    seen_cert = retired_cert | {v["cert_pin"] for v in current.values()}
    seen_spki = retired_spki | {v["spki_pin"] for v in current.values()}
    nonces = {strictly_parse(raw, endpoint.FIELDS)["nonce"] for raw in history}
    for generation, raw in enumerate(extension, offset + 1):
        if type(raw) is not bytes or not 0 < len(raw) <= endpoint.MAX_EVENT:
            raise EvidenceRejected("invalid mixed succession event")
        try:
            doc = strictly_parse(raw, FIELDS)
        except EvidenceRejected:
            doc = strictly_parse(raw, endpoint.FIELDS)
        nonce = doc["nonce"]
        check_hex(nonce)
        if nonce in nonces:
            raise EvidenceRejected("repeated historical nonce")
        if doc["version"] == VERSION:
            new = _decode_roster(doc["new_governors"])
            added = set(new) - set(active)
            removed = set(active) - set(new)
            if added.intersection(seen_governors | reserved):
                raise EvidenceRejected("retired or reserved governor key")
            expected = _body(registry_id, generation, prior, active, new, nonce)
            _verify_rotation(raw, doc, expected, active, new)
            retired_governors.update(removed)
            seen_governors.update(added)
            active = new
        elif doc["version"] == endpoint.VERSION:
            role = doc["role"]
            if type(role) is not str or role not in endpoint.ROLES:
                raise EvidenceRejected("invalid endpoint role")
            old, new = current[role], endpoint._endpoint(doc["new_endpoint"])
            expected = endpoint._body(registry_id, generation, prior, role,
                                      old, new, nonce, active)
            endpoint._verify(raw, expected, active)
            rotated = new["spki_pin"] != old["spki_pin"]
            if new["cert_pin"] in seen_cert or (rotated and new["spki_pin"] in seen_spki):
                raise EvidenceRejected("retired endpoint pin reused")
            candidate = {**current, role: new}
            endpoint._pair(candidate["issuer"], candidate["observer"])
            retired_cert.add(old["cert_pin"])
            seen_cert.add(new["cert_pin"])
            if rotated:
                retired_spki.add(old["spki_pin"])
                seen_spki.add(new["spki_pin"])
            current = candidate
        else:
            raise EvidenceRejected("unknown mixed succession event version")
        nonces.add(nonce)
        prior = digest(raw)
    if prior != independent_head:
        raise EvidenceRejected("mixed governance history rollback or conflict")
    return {"status": "VERIFIED_PINNED_MIXED_GOVERNANCE_SUCCESSION",
            "registry_id": registry_id, "generation": independent_generation,
            "head": prior, "base_checkpoint_digest": checkpoint_pin,
            "active_governor_ids": sorted(active), "retired_governor_ids": sorted(retired_governors),
            "issuer": current["issuer"], "observer": current["observer"],
            "retired_cert_pins": sorted(retired_cert), "retired_spki_pins": sorted(retired_spki),
            "decision": "HOLD", "authorization": "DENY"}


def readback(*, succession, request):
    if type(request) is not dict or "first" in request or "second" in request:
        raise EvidenceRejected("caller endpoint override denied")
    state = inspect(**succession)
    if request.get("service_id") != state["registry_id"]:
        raise EvidenceRejected("registry service mismatch")
    return endpoint.transport_readback(first=state["issuer"], second=state["observer"],
                                       **request)
