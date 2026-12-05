#!/usr/bin/env python3
"""PALACO v3.3: historically bound witness publication trust succession.

Governance-verified v2.1 append-only registry transition, independently
pinned historical witness registry, and new Ed25519 signatures that bind
the v3.2 publication hash to the exact historical registry revision.
Never assumes witness signature creation time; always GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_revocation_publication_v32",
    Path(__file__).with_name("rfc3161_revocation_publication_witnesses.py"))
publication = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(publication)
_registry_spec = importlib.util.spec_from_file_location(
    "palaco_historical_witness_registry_v21",
    Path(__file__).with_name("witness_trust_registry_continuity.py"))
registry = importlib.util.module_from_spec(_registry_spec)
_registry_spec.loader.exec_module(registry)

DOMAIN = b"PALACO-REVOCATION-PUBLICATION-TRUST-SUCCESSION-V3.3\x00"


def _deny(reason):
    return {"publication_trust_succession_valid": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _binding(publication_sha256, old_registry_sha256, revision):
    return registry._canonical({
        "schema_version": "3.3.0",
        "publication_sha256": publication_sha256,
        "historical_registry_sha256": old_registry_sha256,
        "historical_registry_revision": revision
    })


def verify_historical_publication_trust_succession(
        publication_inputs, historical_registry_raw, proposed_registry_raw,
        expected_historical_registry_sha256, expected_proposed_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors, witness_registry_binding_signatures,
        expected_witness_registry_binding_sha256):
    """Bind the attested publication to a governed historical trust revision.

    All digest pins, governance keys, organizational affiliations and the
    timing/provenance of historical registry selection are external trust.
    """
    if (type(publication_inputs) is not dict
            or set(publication_inputs) != {
                "history_inputs", "raw_publication_statement",
                "expected_publication_sha256", "witness_signatures",
                "trusted_witness_keys", "witness_organizations",
                "revoked_witnesses"}
            or type(expected_witness_registry_binding_sha256) is not str
            or not registry.HEX64.fullmatch(expected_witness_registry_binding_sha256)
            or type(witness_registry_binding_signatures) is not list
            or not 2 <= len(witness_registry_binding_signatures) <= 16):
        return _deny("invalid-historical-publication-binding-policy")
    try:
        historic = registry._decode(historical_registry_raw)
        current = registry._decode(proposed_registry_raw)
    except ValueError as exc:
        return _deny("invalid-witness-registry-" + str(exc))
    transition = registry.verify_witness_trust_registry_transition(
        historical_registry_raw, proposed_registry_raw,
        expected_historical_registry_sha256, expected_proposed_registry_sha256,
        governance_signatures, governance_keys, governance_organizations,
        revoked_governors)
    if not transition["registry_transition_valid"]:
        return _deny("witness-trust-transition-" + transition["reason"])
    # The caller cannot silently substitute current trust for historical trust.
    historical_keys = {w: m["key_hex"] for w, m in historic["members"].items()}
    historical_orgs = {w: m["organization"] for w, m in historic["members"].items()}
    if (publication_inputs["trusted_witness_keys"] != historical_keys
            or publication_inputs["witness_organizations"] != historical_orgs
            or publication_inputs["revoked_witnesses"] != set(historic["revoked_ids"])):
        return _deny("historical-witness-trust-snapshot-mismatch")
    # Full underlying v3.1 history + v3.2 witness validation.
    observed = publication.verify_independent_publication_witnesses(
        **publication_inputs)
    if not observed["publication_witnesses_valid"]:
        return _deny("publication-" + observed["reason"])
    msg = _binding(observed["publication_sha256"],
                   expected_historical_registry_sha256, historic["revision"])
    binding_digest = hashlib.sha256(DOMAIN + msg).hexdigest()
    if binding_digest != expected_witness_registry_binding_sha256:
        return _deny("independent-publication-registry-binding-pin-mismatch")
    witnessed_ids = {entry["witness_id"]
                     for entry in publication_inputs["witness_signatures"]}
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in witness_registry_binding_signatures:
        if type(entry) is not dict or set(entry) != {"witness_id", "signature_hex"}:
            return _deny("invalid-historical-binding-signature-entry")
        wid, signature = entry["witness_id"], entry["signature_hex"]
        if (type(wid) is not str or not registry.ID.fullmatch(wid)
                or type(signature) is not str
                or not registry.HEX128.fullmatch(signature)
                or wid not in witnessed_ids):
            return _deny("unbound-historical-publication-witness")
        if wid in seen_ids or wid in historic["revoked_ids"]:
            return _deny("duplicate-or-historically-revoked-witness")
        key = historical_keys.get(wid)
        org = historical_orgs.get(wid)
        if key is None or org is None:
            return _deny("untrusted-historical-binding-witness")
        if key in seen_keys:
            return _deny("duplicate-historical-binding-key")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + msg)
        except (ValueError, InvalidSignature):
            return _deny("invalid-historical-binding-signature")
        seen_ids.add(wid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-historical-binding-organizations")
    return {
        "publication_trust_succession_valid": True, "rfc3161_validated": False,
        "historical_signing_time_proven": False,
        "authorization_granted": False, "release_gate": "HOLD",
        "state": "pending-review",
        "reason": "governance-verified-historical-publication-trust-no-signing-time-proof",
        "historical_registry_revision": historic["revision"],
        "proposed_registry_revision": current["revision"],
        "historical_registry_sha256": expected_historical_registry_sha256,
        "proposed_registry_sha256": expected_proposed_registry_sha256,
        "witness_binding_sha256": binding_digest,
        "publication_sha256": observed["publication_sha256"],
        "terminal_checkpoint_sha256": observed["terminal_checkpoint_sha256"],
        "historical_binding_organizations": len(seen_orgs),
    }
