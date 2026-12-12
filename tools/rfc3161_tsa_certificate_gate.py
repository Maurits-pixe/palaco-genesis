#!/usr/bin/env python3
"""PALACO v2.8: pinned direct-CA TSA certificate and signed CRL gate.

Strict offline, single-hop X.509 validation; CRL must be supplied and
cryptographically verified. OCSP and full RFC5280 path construction are NOT
implemented. A caller-authenticated evaluation time is required; this
cannot establish objective timestamp creation time or authorize release.
"""
import hashlib
import importlib.util
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID

_spec = importlib.util.spec_from_file_location(
    "palaco_cms_signer_v27",
    Path(__file__).with_name("rfc3161_cms_signer_verification.py"))
cms = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cms)

MAX_DER = 131072
MAX_CRL = 2 * 1024 * 1024


def _deny(reason):
    return {"tsa_certificate_gate_valid": False, "cms_signature_verified": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _verify_signed_object(obj, key):
    """Use cryptography's X509 signature algorithm; refuse weak algorithms."""
    if obj.signature_hash_algorithm is None or not isinstance(obj.signature_hash_algorithm, hashes.SHA256):
        raise ValueError("unsupported-certificate-or-crl-signature-hash")
    if isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("unsupported-ca-curve")
        key.verify(obj.signature, obj.tbs_certificate_bytes if isinstance(obj, x509.Certificate)
                   else obj.tbs_certlist_bytes, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 3072:
            raise ValueError("weak-ca-rsa-key")
        key.verify(obj.signature, obj.tbs_certificate_bytes if isinstance(obj, x509.Certificate)
                   else obj.tbs_certlist_bytes, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError("unsupported-ca-public-key")


def _extension(obj, oid):
    try:
        return obj.extensions.get_extension_for_oid(oid)
    except x509.ExtensionNotFound as exc:
        raise ValueError("missing-x509-required-extension") from exc


def _utc(dt):
    if dt is None:
        raise ValueError("missing-crl-time")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def verify_pinned_tsa_certificate_and_crl(
        raw_response, expected_response_sha256, expected_token_sha256,
        expected_imprint_sha256, trusted_signer_ski, tsa_certificate_der,
        expected_tsa_certificate_sha256, trust_root_der,
        expected_trust_root_sha256, signed_crl_der,
        expected_crl_sha256, externally_pinned_evaluation_unix,
        expected_nonce=None):
    """Verify direct-root TSA certificate, its CRL, then v2.7 CMS signature.

    The caller MUST authenticate all external pins, evaluation time and the
    selected root. A signed CRL is not evidence that the publisher supplied
    a complete, non-equivocating or globally latest revocation history.
    """
    required = (expected_tsa_certificate_sha256, expected_trust_root_sha256,
                expected_crl_sha256)
    if (any(type(x) is not str or not cms.preflight.HEX64.fullmatch(x) for x in required)
            or type(externally_pinned_evaluation_unix) is not int
            or not 1 <= externally_pinned_evaluation_unix <= 253402300799):
        return _deny("missing-authenticated-x509-policy")
    if (type(tsa_certificate_der) is not bytes or not 1 <= len(tsa_certificate_der) <= MAX_DER
            or type(trust_root_der) is not bytes or not 1 <= len(trust_root_der) <= MAX_DER
            or type(signed_crl_der) is not bytes or not 1 <= len(signed_crl_der) <= MAX_CRL):
        return _deny("invalid-x509-evidence-byte-budget")
    for raw, pin in ((tsa_certificate_der, expected_tsa_certificate_sha256),
                     (trust_root_der, expected_trust_root_sha256),
                     (signed_crl_der, expected_crl_sha256)):
        if hashlib.sha256(raw).hexdigest() != pin:
            return _deny("independent-x509-evidence-pin-mismatch")
    try:
        leaf = x509.load_der_x509_certificate(tsa_certificate_der)
        root = x509.load_der_x509_certificate(trust_root_der)
        crl = x509.load_der_x509_crl(signed_crl_der)
        # cryptography accepts some BER variants: demand canonical DER form.
        if (leaf.public_bytes(serialization.Encoding.DER) != tsa_certificate_der
                or root.public_bytes(serialization.Encoding.DER) != trust_root_der
                or crl.public_bytes(serialization.Encoding.DER) != signed_crl_der):
            raise ValueError("noncanonical-x509-der")
        instant = datetime.fromtimestamp(externally_pinned_evaluation_unix,
                                         tz=timezone.utc)
        for cert in (leaf, root):
            if not (cert.not_valid_before_utc <= instant <= cert.not_valid_after_utc):
                raise ValueError("certificate-outside-external-evaluation-time")
        if root.subject != root.issuer or leaf.issuer != root.subject:
            raise ValueError("untrusted-direct-root-issuer")
        root_bc = _extension(root, ExtensionOID.BASIC_CONSTRAINTS)
        root_usage = _extension(root, ExtensionOID.KEY_USAGE)
        leaf_bc = _extension(leaf, ExtensionOID.BASIC_CONSTRAINTS)
        leaf_usage = _extension(leaf, ExtensionOID.KEY_USAGE)
        leaf_eku = _extension(leaf, ExtensionOID.EXTENDED_KEY_USAGE)
        if (not root_bc.critical or not root_bc.value.ca
                or not root_usage.critical or not root_usage.value.key_cert_sign
                or not root_usage.value.crl_sign):
            raise ValueError("invalid-root-ca-constraints")
        if (leaf_bc.value.ca or not leaf_usage.value.digital_signature
                or leaf_usage.value.key_cert_sign or not leaf_eku.critical
                or list(leaf_eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]):
            raise ValueError("invalid-tsa-eku-or-key-usage")
        root_key = root.public_key()
        _verify_signed_object(root, root_key)
        _verify_signed_object(leaf, root_key)
        if crl.issuer != root.subject:
            raise ValueError("crl-issuer-mismatch")
        _verify_signed_object(crl, root_key)
        if not (_utc(crl.last_update_utc) <= instant <= _utc(crl.next_update_utc)):
            raise ValueError("stale-or-future-x509-crl")
        # Delta and indirect CRLs require extra processing: deny.
        for unsupported in (ExtensionOID.DELTA_CRL_INDICATOR,
                            ExtensionOID.ISSUING_DISTRIBUTION_POINT):
            try:
                crl.extensions.get_extension_for_oid(unsupported)
            except x509.ExtensionNotFound:
                continue
            raise ValueError("unsupported-delta-or-indirect-crl")
        if crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None:
            raise ValueError("revoked-tsa-certificate")
        ski = _extension(leaf, ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest
        if ski != trusted_signer_ski:
            raise ValueError("tsa-certificate-signer-ski-mismatch")
        spki = leaf.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        cms_result = cms.verify_pinned_cms_signerinfo(
            raw_response, expected_response_sha256, expected_token_sha256,
            expected_imprint_sha256, trusted_signer_ski, spki,
            hashlib.sha256(spki).hexdigest(), expected_nonce)
        if not cms_result["cms_signature_verified"]:
            return _deny("cms-" + cms_result["reason"])
    except (ValueError, InvalidSignature, TypeError, OverflowError) as exc:
        return _deny("invalid-x509-path-or-revocation-" + str(exc))
    return {"tsa_certificate_gate_valid": True, "cms_signature_verified": True,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "pinned-direct-ca-and-signed-crl-verified-no-complete-rfc3161",
            "tsa_certificate_sha256": expected_tsa_certificate_sha256,
            "trusted_root_sha256": expected_trust_root_sha256,
            "crl_sha256": expected_crl_sha256}
