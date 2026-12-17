#!/usr/bin/env python3
"""PALACO v2.5: strict bounded DER envelope intake for RFC 3161 responses.

Parse only TimeStampResp / PKIStatusInfo / CMS ContentInfo envelope.
This MUST NOT be interpreted as CMS signature, TSTInfo, X.509, CRL, OCSP,
TSA clock, or certificate-path verification. No authority is issued.
"""
import hashlib
import re

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TOKEN_BYTES = 1024 * 1024
SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def _deny(reason):
    return {"rfc3161_envelope_valid": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False, "authorization_granted": False,
            "release_gate": "HOLD", "reason": reason, "state": "quarantined"}


def _tlv(buf, position, end):
    """Return (tag, content_start, content_end, next_offset), strict DER."""
    if position >= end:
        raise ValueError("truncated-der-tag")
    tag = buf[position]
    if (tag & 31) == 31:
        raise ValueError("unsupported-high-tag-number")
    position += 1
    if position >= end:
        raise ValueError("truncated-der-length")
    first = buf[position]
    position += 1
    if first < 128:
        size = first
    else:
        length_bytes = first & 127
        if length_bytes == 0:
            raise ValueError("indefinite-der-length")
        if length_bytes > 4 or position + length_bytes > end:
            raise ValueError("invalid-der-length")
        encoded = buf[position:position + length_bytes]
        if encoded[0] == 0:
            raise ValueError("nonminimal-der-length")
        size = int.from_bytes(encoded, "big")
        if size < 128:
            raise ValueError("nonminimal-der-length")
        position += length_bytes
    if size > end - position:
        raise ValueError("der-overrun")
    return tag, position, position + size, position + size


def _one(buf, start, end, tag):
    node = _tlv(buf, start, end)
    if node[0] != tag or node[3] != end:
        raise ValueError("unexpected-der-object")
    return node


def _integer(buf, start, end):
    node = _one(buf, start, end, 2)
    raw = buf[node[1]:node[2]]
    if not raw or len(raw) > 4 or raw[0] & 128:
        raise ValueError("invalid-pki-status-integer")
    if len(raw) > 1 and raw[0] == 0 and not raw[1] & 128:
        raise ValueError("nonminimal-pki-status-integer")
    return int.from_bytes(raw, "big")


def inspect_pinned_rfc3161_response(raw_response, expected_response_sha256,
                                     expected_token_sha256):
    """Read-only RFC 3161 outer envelope preflight with independent byte pins.

    A syntactically valid envelope is NOT a valid RFC 3161 timestamp token.
    """
    if (type(expected_response_sha256) is not str
            or not HEX64.fullmatch(expected_response_sha256)
            or type(expected_token_sha256) is not str
            or not HEX64.fullmatch(expected_token_sha256)):
        return _deny("missing-independent-rfc3161-byte-pins")
    if (type(raw_response) is not bytes
            or not 1 <= len(raw_response) <= MAX_RESPONSE_BYTES):
        return _deny("invalid-rfc3161-response-byte-budget")
    if hashlib.sha256(raw_response).hexdigest() != expected_response_sha256:
        return _deny("rfc3161-response-pin-mismatch")
    try:
        root = _one(raw_response, 0, len(raw_response), 0x30)
        status_node = _tlv(raw_response, root[1], root[2])
        if status_node[0] != 0x30:
            raise ValueError("missing-pki-status-info")
        status_field = _tlv(raw_response, status_node[1], status_node[2])
        status = _integer(raw_response, status_node[1], status_field[3])
        # Optional statusString and failInfo are not needed for positive
        # validation: reject extensions rather than risk interpreting them.
        if status_field[3] != status_node[2]:
            raise ValueError("unsupported-pki-status-extensions")
        if status not in (0, 1):
            raise ValueError("non-granted-pki-status")
        if status_node[3] == root[2]:
            raise ValueError("missing-timestamp-token")
        token_start = status_node[3]
        token = _one(raw_response, token_start, root[2], 0x30)
        if root[2] - token_start > MAX_TOKEN_BYTES:
            raise ValueError("timestamp-token-byte-budget")
        oid = _tlv(raw_response, token[1], token[2])
        if (oid[0] != 0x06
                or raw_response[token[1]:oid[3]] != SIGNED_DATA_OID):
            raise ValueError("missing-cms-signeddata-oid")
        wrapper = _tlv(raw_response, oid[3], token[2])
        if wrapper[0] != 0xA0 or wrapper[3] != token[2]:
            raise ValueError("invalid-cms-content-wrapper")
        _one(raw_response, wrapper[1], wrapper[2], 0x30)
        token_bytes = raw_response[token_start:root[2]]
        token_sha = hashlib.sha256(token_bytes).hexdigest()
    except ValueError as exc:
        return _deny(str(exc))
    if token_sha != expected_token_sha256:
        return _deny("timestamp-token-independent-pin-mismatch")
    return {"rfc3161_envelope_valid": True, "rfc3161_validated": False,
            "historical_signing_time_proven": False, "authorization_granted": False,
            "release_gate": "HOLD", "state": "pending-review",
            "reason": "rfc3161-der-envelope-only-no-cryptographic-validation",
            "pki_status": status, "response_sha256": expected_response_sha256,
            "token_sha256": token_sha}
