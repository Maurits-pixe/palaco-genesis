#!/usr/bin/env python3
"""PALACO v2.7: CMS ECDSA-P256 SignerInfo cryptographic verification.

Restricted *certificate-free* CMS subset with caller-pinned SPKI and SKI.
No X.509 certification path, revocation, TSA EKU, reliable clock or complete
RFC 3161 validation. All outcomes preserve GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

_spec = importlib.util.spec_from_file_location(
    "palaco_rfc3161_tstinfo_v26",
    Path(__file__).with_name("rfc3161_tstinfo_preflight.py"))
preflight = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preflight)

base = preflight.base
SHA256_OID = preflight.SHA256_OID
ECDSA_SHA256_OID = bytes.fromhex("06082a8648ce3d040302")
CONTENT_TYPE_ATTR_OID = bytes.fromhex("06092a864886f70d010903")
MESSAGE_DIGEST_ATTR_OID = bytes.fromhex("06092a864886f70d010904")
MAX_SKI_BYTES = 64
MAX_SPKI_BYTES = 2048
MAX_SIGNATURE_BYTES = 144


def _deny(reason):
    return {"cms_signature_verified": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _only(buf, position, stop, tag):
    node = base._tlv(buf, position, stop)
    if node[0] != tag:
        raise ValueError("unexpected-cms-signer-der-tag")
    return node


def _alg(buf, position, stop, oid, message):
    node = _only(buf, position, stop, 0x30)
    nested = _only(buf, node[1], node[2], 0x06)
    if buf[node[1]:nested[3]] != oid or nested[3] != node[2]:
        raise ValueError(message)
    return node


def _signed_attributes(buf, start, end, tst):
    """Check exact DER SET-of two signed attributes, no bypass/duplicates."""
    attrs = []
    position = start
    while position < end:
        node = _only(buf, position, end, 0x30)
        attrs.append(buf[position:node[3]])
        position = node[3]
        if len(attrs) > 2:
            raise ValueError("unsupported-cms-signed-attributes")
    if len(attrs) != 2 or attrs != sorted(attrs):
        raise ValueError("missing-duplicate-or-unsorted-cms-attributes")
    seen = set()
    for raw in attrs:
        node = base._one(raw, 0, len(raw), 0x30)
        oid = _only(raw, node[1], node[2], 0x06)
        oidraw = raw[node[1]:oid[3]]
        if oidraw in seen:
            raise ValueError("duplicate-cms-signed-attribute")
        seen.add(oidraw)
        values = _only(raw, oid[3], node[2], 0x31)
        if values[3] != node[2]:
            raise ValueError("cms-attribute-trailing-bytes")
        if oidraw == CONTENT_TYPE_ATTR_OID:
            value = _only(raw, values[1], values[2], 0x06)
            if (value[3] != values[2] or
                    raw[values[1]:value[3]] != preflight.DATA_TSTINFO_OID):
                raise ValueError("cms-signed-contenttype-mismatch")
        elif oidraw == MESSAGE_DIGEST_ATTR_OID:
            value = _only(raw, values[1], values[2], 0x04)
            if (value[3] != values[2] or
                    raw[value[1]:value[2]] != hashlib.sha256(tst).digest()):
                raise ValueError("cms-signed-messagedigest-mismatch")
        else:
            raise ValueError("unsupported-cms-signed-attribute")
    if seen != {CONTENT_TYPE_ATTR_OID, MESSAGE_DIGEST_ATTR_OID}:
        raise ValueError("missing-required-cms-signed-attribute")
    return attrs


def verify_pinned_cms_signerinfo(raw_response, expected_response_sha256,
                                  expected_token_sha256, expected_imprint_sha256,
                                  trusted_signer_ski, trusted_spki_der,
                                  expected_spki_sha256, expected_nonce=None):
    """Verify one ECDSA-P256/SHA256 CMS signature with authenticated SPKI pin.

    The caller MUST independently authenticate the SPKI pin, signer SKI and
    imprint pin. Passing hashes computed from an untrusted token is unsafe.
    """
    if (type(trusted_signer_ski) is not bytes
            or not 1 <= len(trusted_signer_ski) <= MAX_SKI_BYTES
            or type(trusted_spki_der) is not bytes
            or not 1 <= len(trusted_spki_der) <= MAX_SPKI_BYTES
            or type(expected_spki_sha256) is not str
            or not preflight.HEX64.fullmatch(expected_spki_sha256)):
        return _deny("missing-authenticated-cms-public-key-policy")
    if hashlib.sha256(trusted_spki_der).hexdigest() != expected_spki_sha256:
        return _deny("cms-signer-spki-pin-mismatch")
    earlier = preflight.inspect_pinned_rfc3161_tstinfo(
        raw_response, expected_response_sha256, expected_token_sha256,
        expected_imprint_sha256, expected_nonce)
    if not earlier["rfc3161_content_preflight_valid"]:
        return _deny("tstinfo-" + earlier["reason"])
    try:
        # Keep the trust boundary exact: no embedded certs, signer ambiguity,
        # unsigned attributes, or noncanonical signed attribute encodings.
        root = base._one(raw_response, 0, len(raw_response), 0x30)
        status = base._tlv(raw_response, root[1], root[2])
        content = base._one(raw_response, status[3], root[2], 0x30)
        content_oid = _only(raw_response, content[1], content[2], 0x06)
        explicit = _only(raw_response, content_oid[3], content[2], 0xA0)
        signed = base._one(raw_response, explicit[1], explicit[2], 0x30)
        p, end = signed[1], signed[2]
        version = _only(raw_response, p, end, 0x02)
        p = version[3]
        digest_algorithms = _only(raw_response, p, end, 0x31)
        p = digest_algorithms[3]
        encap = _only(raw_response, p, end, 0x30)
        enc_oid = _only(raw_response, encap[1], encap[2], 0x06)
        encapsulation = _only(raw_response, enc_oid[3], encap[2], 0xA0)
        tst_octet = base._one(raw_response, encapsulation[1], encapsulation[2], 0x04)
        tst = raw_response[tst_octet[1]:tst_octet[2]]
        signers = _only(raw_response, encap[3], end, 0x31)
        signer = _only(raw_response, signers[1], signers[2], 0x30)
        if signer[3] != signers[2]:
            raise ValueError("multiple-cms-signers-not-supported")
        p, end = signer[1], signer[2]
        ver = _only(raw_response, p, end, 0x02)
        if raw_response[ver[1]:ver[2]] != b"\x03":
            raise ValueError("unsupported-cms-signer-version")
        p = ver[3]
        ski = _only(raw_response, p, end, 0x80)
        if raw_response[ski[1]:ski[2]] != trusted_signer_ski:
            raise ValueError("cms-signer-identifier-mismatch")
        p = ski[3]
        digest = _alg(raw_response, p, end, SHA256_OID, "unsupported-signer-digest")
        p = digest[3]
        attrs = _only(raw_response, p, end, 0xA0)
        _signed_attributes(raw_response, attrs[1], attrs[2], tst)
        # DER signature input for signedAttrs is universal SET OF (0x31),
        # not the [0] IMPLICIT context-specific tag present in SignerInfo.
        signed_bytes = b"\x31" + raw_response[p + 1:attrs[3]]
        p = attrs[3]
        signature_alg = _alg(raw_response, p, end, ECDSA_SHA256_OID,
                             "unsupported-cms-signature-algorithm")
        p = signature_alg[3]
        sig = _only(raw_response, p, end, 0x04)
        if sig[3] != end or not 1 <= sig[2] - sig[1] <= MAX_SIGNATURE_BYTES:
            raise ValueError("unsupported-cms-signer-trailing-fields")
        signature = raw_response[sig[1]:sig[2]]
        r, s = utils.decode_dss_signature(signature)
        if utils.encode_dss_signature(r, s) != signature:
            raise ValueError("noncanonical-cms-ecdsa-signature")
        key = serialization.load_der_public_key(trusted_spki_der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("unsupported-cms-signer-public-key")
        key.verify(signature, signed_bytes, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature, TypeError) as exc:
        return _deny("invalid-cms-signature-or-structure-" + str(exc))
    return {"cms_signature_verified": True, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "cms-ecdsa-signature-verified-certification-path-unverified",
            "tstinfo_claimed_gen_time": earlier["tstinfo_claimed_gen_time"],
            "signer_spki_sha256": expected_spki_sha256,
            "token_sha256": expected_token_sha256}
