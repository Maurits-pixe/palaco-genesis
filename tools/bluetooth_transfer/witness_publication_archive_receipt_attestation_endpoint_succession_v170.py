"""v17.0 dual-governor endpoint succession with independent high-water pins.

Read-only history verification. Retired TLS pins cannot be reactivated.
Fixed endpoint names/ports and governance roster for this reference.
GO-13 DRAFT/HOLD/DENY; no automatic trust advancement or deployment.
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
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_attestation_anchor_deadline_v169 import _pair, _endpoint, readback as transport_readback

VERSION = "PALACO-BT-CI-ENDPOINT-SUCCESSION-V1"
GENESIS = "PALACO-BT-CI-ENDPOINT-GENESIS-V1"
FIELDS = {"version", "registry_id", "generation", "previous_digest",
          "role", "old_endpoint", "new_endpoint", "nonce", "governor_ids",
          "decision", "authorization", "signatures"}
ROLES = ("issuer", "observer")
MAX_EVENTS = 1024
MAX_EVENT = 8192


def _roster(governors):
    if (type(governors) is not dict or len(governors) != 2 or any(
            type(identity) is not str or not isinstance(key, Ed25519PublicKey)
            or public_id(key) != identity for identity, key in governors.items())):
        raise EvidenceRejected("two distinct independently trusted governors required")
    return dict(governors)


def genesis_bytes(registry_id, first, second, governors):
    check_hex(registry_id)
    roster = _roster(governors)
    a, b = _pair(first, second)
    if ZERO in (a["cert_pin"], a["spki_pin"], b["cert_pin"], b["spki_pin"]):
        raise EvidenceRejected("zero TLS pin")
    return serialize({"version": GENESIS, "registry_id": registry_id,
                      "issuer": a, "observer": b, "governor_ids": sorted(roster),
                      "decision": "HOLD", "authorization": "DENY"})


def _body(registry_id, generation, previous_digest, role, old, new, nonce, governors):
    for pin in (registry_id, previous_digest, nonce):
        check_hex(pin)
    _roster(governors)
    if (type(generation) is not int or not 1 <= generation <= MAX_EVENTS
            or type(role) is not str or role not in ROLES):
        raise EvidenceRejected("invalid endpoint succession generation or role")
    old, new = _endpoint(old), _endpoint(new)
    if (old["host"] != new["host"] or old["port"] != new["port"]
            or old["cert_pin"] == new["cert_pin"]
            or ZERO in (new["cert_pin"], new["spki_pin"])):
        raise EvidenceRejected("endpoint migration or unchanged certificate denied")
    return {"version": VERSION, "registry_id": registry_id,
            "generation": generation, "previous_digest": previous_digest,
            "role": role, "old_endpoint": old, "new_endpoint": new,
            "nonce": nonce, "governor_ids": sorted(governors),
            "decision": "HOLD", "authorization": "DENY"}


def sign_transition(registry_id, generation, previous_digest, role, old, new,
                    nonce, keys):
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(key, Ed25519PrivateKey) for key in keys)):
        raise EvidenceRejected("two governor private keys required")
    roster = {public_id(k.public_key()): k.public_key() for k in keys}
    body = _body(registry_id, generation, previous_digest, role, old, new,
                 nonce, roster)
    signatures = {public_id(k.public_key()): base64.b64encode(
        k.sign(serialize(body))).decode("ascii") for k in keys}
    raw = serialize({**body, "signatures": signatures})
    if len(raw) > MAX_EVENT:
        raise EvidenceRejected("endpoint transition oversized")
    return raw


def _verify(raw, expected, governors):
    doc = strictly_parse(raw, FIELDS)
    if (serialize(doc) != raw or serialize({k: v for k, v in doc.items()
            if k != "signatures"}) != serialize(expected)):
        raise EvidenceRejected("endpoint transition binding mismatch")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(governors):
        raise EvidenceRejected("missing endpoint governor quorum")
    for identity, key in governors.items():
        try:
            encoded = signatures[identity]
            if type(encoded) is not str:
                raise ValueError("non-text signature")
            binary = base64.b64decode(encoded, validate=True)
            if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
                raise ValueError("noncanonical signature")
            key.verify(binary, serialize(expected))
        except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
            raise EvidenceRejected("invalid endpoint governor signature") from exc


def inspect(*, registry_id, first, second, governors, genesis_pin,
            history, independent_generation, independent_head):
    """Replay all signed transitions, requiring exact external genesis/head/count."""
    check_hex(genesis_pin)
    check_hex(independent_head)
    governors = _roster(governors)
    first, second = _pair(first, second)
    if digest(genesis_bytes(registry_id, first, second, governors)) != genesis_pin:
        raise EvidenceRejected("genesis configuration not independently pinned")
    if (type(history) is not tuple or type(independent_generation) is not int
            or not 0 <= independent_generation <= MAX_EVENTS
            or len(history) != independent_generation):
        raise EvidenceRejected("incomplete endpoint succession history")
    current = {"issuer": first, "observer": second}
    seen_cert = {first["cert_pin"], second["cert_pin"]}
    seen_spki = {first["spki_pin"], second["spki_pin"]}
    retired_cert, retired_spki, nonces = set(), set(), set()
    prior = genesis_pin
    for generation, raw in enumerate(history, 1):
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_EVENT:
            raise EvidenceRejected("invalid endpoint transition bytes")
        doc = strictly_parse(raw, FIELDS)
        role = doc["role"]
        if type(role) is not str or role not in ROLES:
            raise EvidenceRejected("unknown endpoint role")
        old, new = current[role], _endpoint(doc["new_endpoint"])
        expected = _body(registry_id, generation, prior, role, old, new,
                         doc["nonce"], governors)
        _verify(raw, expected, governors)
        if doc["nonce"] in nonces or new["cert_pin"] in seen_cert:
            raise EvidenceRejected("replayed nonce or previously used certificate")
        rotated = new["spki_pin"] != old["spki_pin"]
        if rotated and new["spki_pin"] in seen_spki:
            raise EvidenceRejected("previously used or retired SPKI key")
        candidate = {**current, role: new}
        _pair(candidate["issuer"], candidate["observer"])
        retired_cert.add(old["cert_pin"])
        seen_cert.add(new["cert_pin"])
        if rotated:
            retired_spki.add(old["spki_pin"])
            seen_spki.add(new["spki_pin"])
        nonces.add(doc["nonce"])
        current, prior = candidate, digest(raw)
    if prior != independent_head:
        raise EvidenceRejected("endpoint history rollback or conflicting head")
    return {"status": "VERIFIED_PINNED_ENDPOINT_SUCCESSION", "registry_id": registry_id,
            "generation": independent_generation, "head": prior,
            "issuer": dict(current["issuer"]), "observer": dict(current["observer"]),
            "retired_cert_pins": sorted(retired_cert), "retired_spki_pins": sorted(retired_spki),
            "decision": "HOLD", "authorization": "DENY"}


def readback(*, registry, request):
    """Opt-in v17.0 transport gate; derives endpoints only from pinned history."""
    if type(registry) is not dict or type(request) is not dict:
        raise EvidenceRejected("registry and readback request required")
    if "first" in request or "second" in request:
        raise EvidenceRejected("caller endpoint override denied")
    checked = inspect(**registry)
    if request.get("service_id") != checked["registry_id"]:
        raise EvidenceRejected("registry not bound to requested service")
    return transport_readback(first=checked["issuer"], second=checked["observer"],
                              **request)
