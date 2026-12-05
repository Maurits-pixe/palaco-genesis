#!/usr/bin/env python3
"""PALACO v3.6 — independently pinned TSA time-policy and chronology review.

Extracts the *cryptographically authenticated* TSTInfo policy OID/genTime
from the exact CMS token reverified by v3.5. Enforces independent OID,
UTC observation-window and TSA validity policy. The external time-window
anchor is independently supplied, not generated from the TSA clock.
No proof of witness signature creation time; always GO-13 HOLD/DENY.
"""
import hashlib
import importlib.util
import re
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509

_spec = importlib.util.spec_from_file_location(
    "palaco_signature_timestamp_binding_v35",
    Path(__file__).with_name("rfc3161_witness_signature_timestamp_binding.py"))
binding = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(binding)

DER = binding.ocsp.gate.cms.preflight.base
HEX64 = binding.claims.registry.HEX64
OID_DIGITS = re.compile(r"[0-9]+(?:\.[0-9]+){1,30}\Z")
MAX_TIME_WINDOW_SECONDS = 86400


def _deny(reason):
    return {"tsa_time_policy_review_valid": False,
            "witness_signature_timestamp_binding_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _oid_arcs(der):
    if not der or len(der) > 64:
        raise ValueError("invalid-tsa-policy-oid-size")
    first = der[0]
    arcs = [min(2, first // 40), first - 40 * min(2, first // 40)]
    pos = 1
    while pos < len(der):
        value = 0
        octets = 0
        while True:
            if pos >= len(der) or octets >= 8:
                raise ValueError("invalid-tsa-policy-oid")
            current = der[pos]
            pos += 1
            octets += 1
            if octets == 1 and current == 128:
                raise ValueError("noncanonical-tsa-policy-oid")
            value = (value << 7) | (current & 127)
            if not current & 128:
                break
        arcs.append(value)
    return ".".join(map(str, arcs))


def _tstinfo_policy_and_time(raw_response):
    """Only parse known strict DER envelope; v3.5 authenticates these bytes."""
    root = DER._one(raw_response, 0, len(raw_response), 0x30)
    status = DER._tlv(raw_response, root[1], root[2])
    content = DER._one(raw_response, status[3], root[2], 0x30)
    oid = DER._tlv(raw_response, content[1], content[2])
    outer = DER._tlv(raw_response, oid[3], content[2])
    signed = DER._one(raw_response, outer[1], outer[2], 0x30)
    p = DER._tlv(raw_response, signed[1], signed[2])[3]
    p = DER._tlv(raw_response, p, signed[2])[3]
    encap = DER._tlv(raw_response, p, signed[2])
    content_oid = DER._tlv(raw_response, encap[1], encap[2])
    explicit = DER._tlv(raw_response, content_oid[3], encap[2])
    octet = DER._one(raw_response, explicit[1], explicit[2], 0x04)
    tst_raw = raw_response[octet[1]:octet[2]]
    tst = DER._one(tst_raw, 0, len(tst_raw), 0x30)
    version = DER._tlv(tst_raw, tst[1], tst[2])
    policy = DER._tlv(tst_raw, version[3], tst[2])
    if policy[0] != 0x06:
        raise ValueError("missing-tsa-tstinfo-policy")
    p = DER._tlv(tst_raw, policy[3], tst[2])[3]
    p = DER._tlv(tst_raw, p, tst[2])[3]
    time_node = DER._tlv(tst_raw, p, tst[2])
    if time_node[0] != 0x18:
        raise ValueError("missing-tsa-generation-time")
    return (_oid_arcs(tst_raw[policy[1]:policy[2]]),
            tst_raw[time_node[1]:time_node[2]].decode("ascii"))


def verify_independent_tsa_time_policy(
        historical_publication_inputs, tsa_gate_inputs, ocsp_der,
        expected_ocsp_sha256, expected_tsa_policy_oid,
        expected_tsa_policy_sha256, trusted_window_start_unix,
        trusted_window_end_unix, independent_time_anchor_sha256):
    """Time POLICY review: cryptographic TSA + independent asserted window.

    Time pins and selected OID MUST be externally authenticated. This
    cannot prove that the claimed genTime corresponds to actual UTC or
    the creation time of any historical witness signature.
    """
    if (type(expected_tsa_policy_oid) is not str
            or not OID_DIGITS.fullmatch(expected_tsa_policy_oid)
            or type(expected_tsa_policy_sha256) is not str
            or not HEX64.fullmatch(expected_tsa_policy_sha256)
            or type(independent_time_anchor_sha256) is not str
            or not HEX64.fullmatch(independent_time_anchor_sha256)
            or type(trusted_window_start_unix) is not int
            or type(trusted_window_end_unix) is not int
            or not 1 <= trusted_window_start_unix <= trusted_window_end_unix <= 253402300799
            or trusted_window_end_unix - trusted_window_start_unix > MAX_TIME_WINDOW_SECONDS):
        return _deny("invalid-independent-tsa-time-policy")
    policy_statement = binding.claims.registry._canonical({
        "schema_version": "3.6.0",
        "tsa_policy_oid": expected_tsa_policy_oid,
        "window_start_unix": trusted_window_start_unix,
        "window_end_unix": trusted_window_end_unix,
        "tsa_certificate_sha256": tsa_gate_inputs.get("expected_tsa_certificate_sha256")
        if type(tsa_gate_inputs) is dict else None,
        "witness_signature_set_imprint_sha256": tsa_gate_inputs.get("expected_imprint_sha256")
        if type(tsa_gate_inputs) is dict else None
    })
    if hashlib.sha256(b"PALACO-TSA-TIME-POLICY-V3.6\x00" + policy_statement).hexdigest() != independent_time_anchor_sha256:
        return _deny("independent-time-policy-anchor-mismatch")
    if hashlib.sha256(b"PALACO-TSA-POLICY-OID-V3.6\x00" + expected_tsa_policy_oid.encode("ascii")).hexdigest() != expected_tsa_policy_sha256:
        return _deny("independent-tsa-policy-oid-pin-mismatch")
    verified = binding.verify_witness_signature_set_timestamp_binding(
        historical_publication_inputs, tsa_gate_inputs, ocsp_der, expected_ocsp_sha256)
    if not verified["witness_signature_timestamp_binding_valid"]:
        return _deny("witness-timestamp-binding-" + verified["reason"])
    try:
        actual_policy, claimed_gen_time = _tstinfo_policy_and_time(
            tsa_gate_inputs["raw_response"])
        # Parsing the full Gregorian date is necessary: v2.6 checks syntax only.
        dt = datetime.strptime(claimed_gen_time, "%Y%m%d%H%M%SZ").replace(
            tzinfo=timezone.utc)
        claimed = int(dt.timestamp())
        if actual_policy != expected_tsa_policy_oid:
            return _deny("tsa-policy-oid-mismatch")
        if not trusted_window_start_unix <= claimed <= trusted_window_end_unix:
            return _deny("tsa-claimed-time-outside-independent-window")
        cert = x509.load_der_x509_certificate(tsa_gate_inputs["tsa_certificate_der"])
        if not cert.not_valid_before_utc <= dt <= cert.not_valid_after_utc:
            return _deny("tsa-claimed-time-outside-certificate-interval")
    except (ValueError, KeyError, TypeError, UnicodeError, OverflowError) as exc:
        return _deny("invalid-tsa-time-policy-evidence-" + str(exc))
    return {"tsa_time_policy_review_valid": True,
            "witness_signature_timestamp_binding_valid": True,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "tsa-policy-and-claimed-time-window-consistent-not-trusted-utc",
            "tsa_policy_oid": actual_policy, "claimed_gen_time_unix": claimed,
            "independent_time_anchor_sha256": independent_time_anchor_sha256,
            "witness_signature_set_sha256": verified["witness_signature_set_sha256"]}
