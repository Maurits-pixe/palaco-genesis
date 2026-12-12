#!/usr/bin/env python3
"""PALACO v2.6: bounded CMS SignedData/TSTInfo structural and imprint review.

This is NOT cryptographic CMS signer, X.509, revocation or RFC3161 validation.
Rejects any token without exactly one encapsulated TSTInfo and nonempty
signerInfos but DOES NOT verify the signerInfos themselves. HOLD always.
"""
import hashlib
import importlib.util
import re
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "palaco_rfc3161_envelope_v25",
    Path(__file__).with_name("rfc3161_envelope_preflight.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

DATA_TSTINFO_OID = bytes.fromhex("060b2a864886f70d0109100104")
SHA256_OID = bytes.fromhex("0609608648016503040201")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
MAX_GENERATION_TIME = 32


def _deny(reason):
    return {"rfc3161_content_preflight_valid": False, "rfc3161_validated": False,
            "cms_signature_verified": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _item(buf, at, stop, tag):
    node = base._tlv(buf, at, stop)
    if node[0] != tag:
        raise ValueError("unexpected-cms-der-tag")
    return node


def _int(buf, at, stop, allowed):
    node = _item(buf, at, stop, 0x02)
    value = buf[node[1]:node[2]]
    if (not value or len(value) > 8 or value[0] & 128
            or len(value) > 1 and value[0] == 0 and not value[1] & 128):
        raise ValueError("invalid-cms-positive-integer")
    number = int.from_bytes(value, "big")
    if number not in allowed:
        raise ValueError("unsupported-cms-integer")
    return node, number


def _oid(buf, at, stop, wanted, reason):
    node = _item(buf, at, stop, 0x06)
    if buf[at:node[3]] != wanted:
        raise ValueError(reason)
    return node


def _tstinfo(raw, expected_imprint, expected_nonce):
    tst = base._one(raw, 0, len(raw), 0x30)
    p, e = tst[1], tst[2]
    version, _ = _int(raw, p, e, (1,))
    p = version[3]
    policy = _item(raw, p, e, 0x06)
    if policy[2] == policy[1]:
        raise ValueError("empty-tstinfo-policy")
    p = policy[3]
    imprint = _item(raw, p, e, 0x30)
    x = imprint[1]
    alg = _item(raw, x, imprint[2], 0x30)
    oid = _oid(raw, alg[1], alg[2], SHA256_OID, "unsupported-imprint-algorithm")
    # SHA-256 AlgorithmIdentifier accepts absent parameters only.
    if oid[3] != alg[2]:
        raise ValueError("unsupported-imprint-algorithm-parameters")
    x = alg[3]
    digest = _item(raw, x, imprint[2], 0x04)
    if digest[3] != imprint[2] or raw[digest[1]:digest[2]] != bytes.fromhex(expected_imprint):
        raise ValueError("tstinfo-message-imprint-mismatch")
    p = imprint[3]
    serial = _item(raw, p, e, 0x02)
    serial_bytes = raw[serial[1]:serial[2]]
    if (not serial_bytes or len(serial_bytes) > 32 or serial_bytes[0] & 128
            or len(serial_bytes) > 1 and serial_bytes[0] == 0 and not serial_bytes[1] & 128):
        raise ValueError("invalid-tstinfo-serial")
    p = serial[3]
    generation = _item(raw, p, e, 0x18)
    date = raw[generation[1]:generation[2]]
    if (not 15 <= len(date) <= MAX_GENERATION_TIME
            or re.fullmatch(rb"[0-9]{14}Z", date) is None):
        raise ValueError("unsupported-tstinfo-generation-time")
    # Reject accuracy/ordering/tsa/extensions for this strict subset.
    p = generation[3]
    if expected_nonce is not None:
        nonce = _item(raw, p, e, 0x02)
        nraw = raw[nonce[1]:nonce[2]]
        if (not nraw or len(nraw) > 32 or nraw[0] & 128
                or len(nraw) > 1 and nraw[0] == 0 and not nraw[1] & 128
                or nraw != expected_nonce):
            raise ValueError("tstinfo-nonce-mismatch")
        p = nonce[3]
    if p != e:
        raise ValueError("unsupported-tstinfo-trailing-fields")
    return date.decode("ascii")


def inspect_pinned_rfc3161_tstinfo(raw_response, expected_response_sha256,
                                  expected_token_sha256, expected_imprint_sha256,
                                  expected_nonce=None):
    """Check structure & imprint against independently authenticated pins.

    This cannot establish signer authenticity, real time or token validity.
    """
    if (type(expected_imprint_sha256) is not str
            or not HEX64.fullmatch(expected_imprint_sha256)
            or expected_nonce is not None and
            (type(expected_nonce) is not bytes or not 1 <= len(expected_nonce) <= 32)):
        return _deny("invalid-independent-imprint-or-nonce-policy")
    enveloped = base.inspect_pinned_rfc3161_response(
        raw_response, expected_response_sha256, expected_token_sha256)
    if not enveloped["rfc3161_envelope_valid"]:
        return _deny("envelope-" + enveloped["reason"])
    try:
        # Re-read with known exact outer envelope bounds.
        root = base._one(raw_response, 0, len(raw_response), 0x30)
        status = base._tlv(raw_response, root[1], root[2])
        content = base._one(raw_response, status[3], root[2], 0x30)
        oid = _oid(raw_response, content[1], content[2],
                   base.SIGNED_DATA_OID, "missing-cms-signeddata-oid")
        explicit = _item(raw_response, oid[3], content[2], 0xA0)
        signed = base._one(raw_response, explicit[1], explicit[2], 0x30)
        at, end = signed[1], signed[2]
        version, _ = _int(raw_response, at, end, (1, 3))
        at = version[3]
        algorithms = _item(raw_response, at, end, 0x31)
        if algorithms[1] == algorithms[2]:
            raise ValueError("missing-digest-algorithms")
        alg = _item(raw_response, algorithms[1], algorithms[2], 0x30)
        digest_alg = _oid(raw_response, alg[1], alg[2],
                          SHA256_OID, "unsupported-cms-digest-algorithm")
        if digest_alg[3] != alg[2] or alg[3] != algorithms[2]:
            raise ValueError("unsupported-cms-digest-parameters")
        at = algorithms[3]
        encap = _item(raw_response, at, end, 0x30)
        enc_oid = _oid(raw_response, encap[1], encap[2],
                       DATA_TSTINFO_OID, "incorrect-tstinfo-content-type")
        explicit_content = _item(raw_response, enc_oid[3], encap[2], 0xA0)
        if explicit_content[3] != encap[2]:
            raise ValueError("invalid-tstinfo-content-wrapper")
        octets = base._one(raw_response, explicit_content[1],
                           explicit_content[2], 0x04)
        tst_raw = raw_response[octets[1]:octets[2]]
        if not tst_raw or len(tst_raw) > 65536:
            raise ValueError("invalid-tstinfo-size")
        generated = _tstinfo(tst_raw, expected_imprint_sha256, expected_nonce)
        at = encap[3]
        # Certificates [0] and revocations [1] are not yet parsed/verified.
        # Reject them rather than allow bypass of trust validation.
        if at < end and raw_response[at] in (0xA0, 0xA1):
            raise ValueError("unverified-cms-certificates-or-revocations")
        signers = _item(raw_response, at, end, 0x31)
        if signers[1] == signers[2] or signers[3] != end:
            raise ValueError("missing-or-unverified-cms-signers")
        # SignerInfos remain opaque. This is a structure preflight, not
        # any claim of cryptographic validity.
    except ValueError as exc:
        return _deny(str(exc))
    return {"rfc3161_content_preflight_valid": True, "rfc3161_validated": False,
            "cms_signature_verified": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "tstinfo-imprint-structure-only-cms-signature-unverified",
            "tstinfo_claimed_gen_time": generated,
            "imprint_sha256": expected_imprint_sha256,
            "token_sha256": expected_token_sha256}
