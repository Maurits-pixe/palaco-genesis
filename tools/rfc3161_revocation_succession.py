#!/usr/bin/env python3
"""PALACO INDUSTRIE v3.0 — independently pinned revocation snapshot succession.

Two fully reverified v2.9 OCSP/CRL snapshots, fixed issuer and TSA identity,
strict CRLNumber/time advance, preservation of previously revoked serials,
and an external transition anchor. Review-only: never select latest trust.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
from cryptography import x509

_spec = importlib.util.spec_from_file_location(
    "palaco_revocation_v29",
    Path(__file__).with_name("rfc3161_ocsp_crl_crosscheck.py"))
ocsp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ocsp)

DOMAIN = b"PALACO-REVOCATION-SUCCESSION-V3.0\x00"
MAX_HISTORY_SERIALS = 100000


def _deny(reason):
    return {"revocation_succession_valid": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _number(crl):
    try:
        value = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise ValueError("missing-crl-number") from exc
    if type(value) is not int or not 0 <= value <= 2**64 - 1:
        raise ValueError("invalid-crl-number")
    return value


def _revocations(crl):
    entries = {}
    for entry in crl:
        if len(entries) >= MAX_HISTORY_SERIALS:
            raise ValueError("oversized-crl-revocation-history")
        serial = entry.serial_number
        if serial in entries:
            raise ValueError("duplicate-crl-revocation-serial")
        entries[serial] = entry.revocation_date_utc
    return entries


def verify_pinned_revocation_succession(
        previous_gate_inputs, previous_ocsp_der, previous_ocsp_sha256,
        proposed_gate_inputs, proposed_ocsp_der, proposed_ocsp_sha256,
        expected_transition_anchor_sha256):
    """Check two independently authenticated, read-only snapshot transitions.

    Caller must independently authenticate ALL old/new digest pins, anchor,
    root policy and time checkpoints. The anchor must be established out of
    band; a self-computed digest is not a trust root.
    """
    hex64 = ocsp.gate.cms.preflight.HEX64
    if (type(previous_gate_inputs) is not dict
            or type(proposed_gate_inputs) is not dict
            or type(expected_transition_anchor_sha256) is not str
            or not hex64.fullmatch(expected_transition_anchor_sha256)):
        return _deny("missing-independent-revocation-succession-anchor")
    mandatory = (
        "expected_trust_root_sha256", "expected_tsa_certificate_sha256",
        "expected_crl_sha256", "externally_pinned_evaluation_unix"
    )
    try:
        if any(previous_gate_inputs[x] != proposed_gate_inputs[x]
               for x in mandatory[:2]):
            return _deny("revocation-root-or-tsa-identity-changed")
        old_time = previous_gate_inputs[mandatory[3]]
        new_time = proposed_gate_inputs[mandatory[3]]
        if (type(old_time) is not int or type(new_time) is not int
                or not 1 <= old_time < new_time <= 253402300799):
            return _deny("revocation-evaluation-time-rollback")
        # No downgrade or altered historical token, imprint or signer context.
        for key in ("expected_response_sha256", "expected_token_sha256",
                    "expected_imprint_sha256", "trusted_signer_ski"):
            if previous_gate_inputs[key] != proposed_gate_inputs[key]:
                return _deny("revocation-review-context-changed")
        old = ocsp.verify_pinned_issuer_ocsp_and_crl(
            previous_gate_inputs, previous_ocsp_der, previous_ocsp_sha256)
        if not old["ocsp_crl_consistent"]:
            return _deny("previous-snapshot-" + old["reason"])
        new = ocsp.verify_pinned_issuer_ocsp_and_crl(
            proposed_gate_inputs, proposed_ocsp_der, proposed_ocsp_sha256)
        if not new["ocsp_crl_consistent"]:
            return _deny("proposed-snapshot-" + new["reason"])
        old_crl = x509.load_der_x509_crl(previous_gate_inputs["signed_crl_der"])
        new_crl = x509.load_der_x509_crl(proposed_gate_inputs["signed_crl_der"])
        previous_number, proposed_number = _number(old_crl), _number(new_crl)
        if proposed_number <= previous_number:
            return _deny("crl-number-rollback-or-replay")
        if new_crl.last_update_utc <= old_crl.last_update_utc:
            return _deny("crl-thisupdate-rollback-or-replay")
        previous_revocations, proposed_revocations = (
            _revocations(old_crl), _revocations(new_crl))
        if not set(previous_revocations).issubset(proposed_revocations):
            return _deny("historical-revocations-removed")
        if any(proposed_revocations[k] != d
               for k, d in previous_revocations.items()):
            return _deny("historical-revocation-date-rewritten")
        anchor = {
            "schema_version": "3.0.0",
            "root_sha256": previous_gate_inputs["expected_trust_root_sha256"],
            "tsa_sha256": previous_gate_inputs["expected_tsa_certificate_sha256"],
            "previous_crl_sha256": previous_gate_inputs["expected_crl_sha256"],
            "proposed_crl_sha256": proposed_gate_inputs["expected_crl_sha256"],
            "previous_ocsp_sha256": previous_ocsp_sha256,
            "proposed_ocsp_sha256": proposed_ocsp_sha256,
            "previous_crl_number": previous_number,
            "proposed_crl_number": proposed_number,
            "previous_evaluation_unix": old_time,
            "proposed_evaluation_unix": new_time,
        }
        anchor_digest = hashlib.sha256(DOMAIN + _canonical(anchor)).hexdigest()
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        return _deny("invalid-revocation-succession-" + str(exc))
    if anchor_digest != expected_transition_anchor_sha256:
        return _deny("revocation-transition-external-anchor-mismatch")
    return {"revocation_succession_valid": True, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "two-pinned-revocation-snapshots-consistent-no-global-history-proof",
            "previous_crl_number": previous_number,
            "proposed_crl_number": proposed_number,
            "transition_anchor_sha256": anchor_digest,
            "preserved_revocations": len(previous_revocations)}
