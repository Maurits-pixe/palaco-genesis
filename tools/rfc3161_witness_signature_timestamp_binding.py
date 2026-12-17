#!/usr/bin/env python3
"""PALACO v3.5 — certificate-checked RFC3161 witness signature-set token binding.

Combines exact v3.3 historical witness publication with v2.9 pinned
direct-issuer OCSP, root-signed CRL, TSA certificate and P256 CMS signature.
This is a restricted RFC3161 profile, NOT complete RFC3161 compliance,
historical signature-creation-time proof or release authorization.
"""
import hashlib
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_witness_claims_v34",
    Path(__file__).with_name("rfc3161_witness_signing_time_claims.py"))
claims = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(claims)
_ocsp_spec = importlib.util.spec_from_file_location(
    "palaco_issuer_ocsp_v29",
    Path(__file__).with_name("rfc3161_ocsp_crl_crosscheck.py"))
ocsp = importlib.util.module_from_spec(_ocsp_spec)
_ocsp_spec.loader.exec_module(ocsp)

DOMAIN = b"PALACO-WITNESS-SIGNATURE-SET-RFC3161-IMPRINT-V3.5\x00"
OCSP_GATE_KEYS = frozenset({
    "raw_response", "expected_response_sha256", "expected_token_sha256",
    "expected_imprint_sha256", "trusted_signer_ski", "tsa_certificate_der",
    "expected_tsa_certificate_sha256", "trust_root_der",
    "expected_trust_root_sha256", "signed_crl_der", "expected_crl_sha256",
    "externally_pinned_evaluation_unix", "expected_nonce"
})


def _deny(reason):
    return {"witness_signature_timestamp_binding_valid": False,
            "cms_signature_verified": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _imprint(signature_set_sha256):
    """RFC3161 SHA-256 imprint of domain-separated signature-set commitment."""
    return hashlib.sha256(DOMAIN + bytes.fromhex(signature_set_sha256)).hexdigest()


def verify_witness_signature_set_timestamp_binding(
        historical_publication_inputs, tsa_gate_inputs,
        ocsp_der, expected_ocsp_sha256):
    """Cryptographic TSA token binding to independently validated witness set.

    Trust anchors/time policy must be external and authenticated. A valid
    TSA token is not proof of an earlier witness signature creation time.
    """
    if (type(historical_publication_inputs) is not dict
            or set(historical_publication_inputs) != claims.TRUST_KEYS
            or type(tsa_gate_inputs) is not dict
            or set(tsa_gate_inputs) not in (
                OCSP_GATE_KEYS, OCSP_GATE_KEYS - {"expected_nonce"})
            or type(expected_ocsp_sha256) is not str
            or not claims.registry.HEX64.fullmatch(expected_ocsp_sha256)):
        return _deny("invalid-historical-publication-or-tsa-policy")
    upstream = claims.trust.verify_historical_publication_trust_succession(
        **historical_publication_inputs)
    if not upstream["publication_trust_succession_valid"]:
        return _deny("historical-publication-" + upstream["reason"])
    sig_digest = claims._signature_set_digest(
        historical_publication_inputs["publication_inputs"],
        historical_publication_inputs["witness_registry_binding_signatures"])
    expected_imprint = _imprint(sig_digest)
    if tsa_gate_inputs["expected_imprint_sha256"] != expected_imprint:
        return _deny("witness-signature-set-imprint-mismatch")
    validation = ocsp.verify_pinned_issuer_ocsp_and_crl(
        tsa_gate_inputs, ocsp_der, expected_ocsp_sha256)
    if not validation["ocsp_crl_consistent"]:
        return _deny("tsa-ocsp-crl-" + validation["reason"])
    # Cryptographic signature, OCSP and CRL are local validations. Temporal
    # context and full RFC3161 policy remain separate independent gates.
    return {"witness_signature_timestamp_binding_valid": True,
            "cms_signature_verified": True,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "cryptographic-witness-imprint-and-tsa-evidence-reviewed-no-historical-time-proof",
            "witness_signature_set_sha256": sig_digest,
            "message_imprint_sha256": expected_imprint,
            "publication_sha256": upstream["publication_sha256"],
            "witness_binding_sha256": upstream["witness_binding_sha256"],
            "historical_registry_revision": upstream["historical_registry_revision"],
            "tsa_certificate_sha256": tsa_gate_inputs["expected_tsa_certificate_sha256"],
            "ocsp_sha256": expected_ocsp_sha256}
