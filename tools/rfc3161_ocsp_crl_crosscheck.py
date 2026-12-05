#!/usr/bin/env python3
"""PALACO INDUSTRIE v2.9 — pinned, issuer-signed OCSP + CRL cross-check.

Strict offline single-response OCSP profile. Direct issuer signing only:
delegated OCSP responders, embedded certs and network fetching are denied.
This does not prove that the provided OCSP/CRL data is the latest history.
GO-13 HOLD/DENY always.
"""
import hashlib
import importlib.util
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

_spec = importlib.util.spec_from_file_location(
    "palaco_tsa_crl_v28", Path(__file__).with_name("rfc3161_tsa_certificate_gate.py"))
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

MAX_OCSP_BYTES = 1024 * 1024


def _deny(reason):
    return {"ocsp_crl_consistent": False, "tsa_certificate_gate_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def verify_pinned_issuer_ocsp_and_crl(
        tsa_gate_inputs, ocsp_der, expected_ocsp_sha256):
    """Run all v2.8 checks; then verify issuer-signed SHA256 OCSP GOOD status.

    All evidence pins, evaluation time, root custody and historical
    revocation policy must be authenticated outside this verifier.
    """
    required = {
        "raw_response", "expected_response_sha256", "expected_token_sha256",
        "expected_imprint_sha256", "trusted_signer_ski", "tsa_certificate_der",
        "expected_tsa_certificate_sha256", "trust_root_der",
        "expected_trust_root_sha256", "signed_crl_der", "expected_crl_sha256",
        "externally_pinned_evaluation_unix"
    }
    if (type(tsa_gate_inputs) is not dict or
            not required.issubset(tsa_gate_inputs) or
            set(tsa_gate_inputs) - required - {"expected_nonce"}):
        return _deny("invalid-tsa-gate-inputs")
    if (type(ocsp_der) is not bytes or not 1 <= len(ocsp_der) <= MAX_OCSP_BYTES or
            type(expected_ocsp_sha256) is not str or
            not gate.cms.preflight.HEX64.fullmatch(expected_ocsp_sha256)):
        return _deny("missing-authenticated-ocsp-evidence")
    if hashlib.sha256(ocsp_der).hexdigest() != expected_ocsp_sha256:
        return _deny("independent-ocsp-pin-mismatch")
    earlier = gate.verify_pinned_tsa_certificate_and_crl(**tsa_gate_inputs)
    if not earlier["tsa_certificate_gate_valid"]:
        return _deny("tsa-crl-" + earlier["reason"])
    try:
        root = x509.load_der_x509_certificate(tsa_gate_inputs["trust_root_der"])
        leaf = x509.load_der_x509_certificate(tsa_gate_inputs["tsa_certificate_der"])
        response = ocsp.load_der_ocsp_response(ocsp_der)
        if response.public_bytes(serialization.Encoding.DER) != ocsp_der:
            raise ValueError("noncanonical-ocsp-der")
        if response.response_status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
            raise ValueError("unsuccessful-ocsp-response")
        responses = list(response.responses)
        if len(responses) != 1:
            raise ValueError("ambiguous-ocsp-responses")
        if response.certificates:
            raise ValueError("untrusted-embedded-ocsp-certificates")
        if response.responder_name != root.subject or response.responder_key_hash is not None:
            raise ValueError("unsupported-ocsp-responder")
        single = responses[0]
        expected = ocsp.OCSPRequestBuilder().add_certificate(
            leaf, root, hashes.SHA256()).build()
        if (single.serial_number != leaf.serial_number
                or not isinstance(single.hash_algorithm, hashes.SHA256)
                or single.issuer_name_hash != expected.issuer_name_hash
                or single.issuer_key_hash != expected.issuer_key_hash):
            raise ValueError("ocsp-certid-does-not-match-tsa")
        at = datetime.fromtimestamp(
            tsa_gate_inputs["externally_pinned_evaluation_unix"], timezone.utc)
        if (single.this_update_utc is None or single.next_update_utc is None
                or not single.this_update_utc <= at <= single.next_update_utc):
            raise ValueError("stale-or-future-ocsp-status")
        # No revoked/unknown status can pass even if the CRL is otherwise valid.
        if single.certificate_status is not ocsp.OCSPCertStatus.GOOD:
            raise ValueError("ocsp-revoked-or-unknown-tsa")
        if not isinstance(response.signature_hash_algorithm, hashes.SHA256):
            raise ValueError("unsupported-ocsp-signature-hash")
        root_key = root.public_key()
        # Shared v2.8 crypto policy: ECDSA P-256 or RSA >=3072 with SHA256.
        if isinstance(root_key, ec.EllipticCurvePublicKey):
            if not isinstance(root_key.curve, ec.SECP256R1):
                raise ValueError("unsupported-ocsp-ca-curve")
            root_key.verify(response.signature, response.tbs_response_bytes,
                            ec.ECDSA(hashes.SHA256()))
        elif isinstance(root_key, rsa.RSAPublicKey):
            if root_key.key_size < 3072:
                raise ValueError("weak-ocsp-ca-rsa-key")
            root_key.verify(response.signature, response.tbs_response_bytes,
                            padding.PKCS1v15(), hashes.SHA256())
        else:
            raise ValueError("unsupported-ocsp-ca-public-key")
    except (ValueError, InvalidSignature, TypeError, OverflowError,
            x509.ExtensionNotFound, AttributeError) as exc:
        return _deny("invalid-ocsp-response-" + str(exc))
    return {"ocsp_crl_consistent": True, "tsa_certificate_gate_valid": True,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "issuer-ocsp-good-and-crl-verified-no-complete-revocation-history",
            "ocsp_sha256": expected_ocsp_sha256,
            "crl_sha256": tsa_gate_inputs["expected_crl_sha256"]}
