#!/usr/bin/env python3
"""PALACO INDUSTRIE v3.1 — anchored, gap-free revocation checkpoint history.

Every adjacent OCSP/CRL pair is independently reverified by the v3.0
succession gate. Checkpoints bind ordered revisions, predecessor digests,
the exact snapshot evidence pins, and a separately pinned terminal head.
No release, issuance, trusted time or global completeness is inferred.
"""
import hashlib
import importlib.util
from pathlib import Path
from cryptography import x509

_spec = importlib.util.spec_from_file_location(
    "palaco_revocation_succession_v30",
    Path(__file__).with_name("rfc3161_revocation_succession.py"))
succession = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(succession)

DOMAIN = b"PALACO-REVOCATION-HISTORY-CHECKPOINT-V3.1\x00"
MAX_SNAPSHOTS = 64
FIELDS = frozenset({"gate_inputs", "ocsp_der", "ocsp_sha256"})
GATE_KEYS = frozenset({
    "raw_response", "expected_response_sha256", "expected_token_sha256",
    "expected_imprint_sha256", "trusted_signer_ski", "tsa_certificate_der",
    "expected_tsa_certificate_sha256", "trust_root_der",
    "expected_trust_root_sha256", "signed_crl_der", "expected_crl_sha256",
    "externally_pinned_evaluation_unix", "expected_nonce"})
HEX64 = succession.ocsp.gate.cms.preflight.HEX64


def _deny(reason):
    return {"revocation_history_valid": False, "split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _checkpoint(snapshot, previous_digest, sequence, transition_anchor):
    gate = snapshot["gate_inputs"]
    crl = x509.load_der_x509_crl(gate["signed_crl_der"])
    payload = {
        "schema_version": "3.1.0", "sequence": sequence,
        "previous_checkpoint_sha256": previous_digest,
        "transition_anchor_sha256": transition_anchor,
        "root_sha256": gate["expected_trust_root_sha256"],
        "tsa_sha256": gate["expected_tsa_certificate_sha256"],
        "crl_sha256": gate["expected_crl_sha256"],
        "crl_number": succession._number(crl),
        "ocsp_sha256": snapshot["ocsp_sha256"],
        "response_sha256": gate["expected_response_sha256"],
        "token_sha256": gate["expected_token_sha256"],
        "imprint_sha256": gate["expected_imprint_sha256"],
        "evaluated_at_unix": gate["externally_pinned_evaluation_unix"]
    }
    return hashlib.sha256(DOMAIN + succession._canonical(payload)).hexdigest()


def verify_revocation_history_checkpoints(
        snapshots, transition_anchors, expected_genesis_checkpoint_sha256,
        expected_terminal_checkpoint_sha256, initial_sequence=0):
    """Check all submitted intermediate states; reject gaps and rewrites.

    Pins and terminal head must come from independently authenticated,
    rollback-resistant custody. A caller-generated hash is not trust.
    """
    if (type(snapshots) is not list
            or not 2 <= len(snapshots) <= MAX_SNAPSHOTS
            or type(transition_anchors) is not list
            or len(transition_anchors) != len(snapshots) - 1
            or type(initial_sequence) is not int
            or not 0 <= initial_sequence <= 2**31 - MAX_SNAPSHOTS
            or any(type(x) is not str or not HEX64.fullmatch(x)
                   for x in (expected_genesis_checkpoint_sha256,
                             expected_terminal_checkpoint_sha256, *transition_anchors))):
        return _deny("invalid-or-unanchored-revocation-history")
    try:
        for i, snap in enumerate(snapshots):
            if (type(snap) is not dict or set(snap) != FIELDS
                    or type(snap["gate_inputs"]) is not dict
                    or not GATE_KEYS.issuperset(snap["gate_inputs"])
                    or not GATE_KEYS.difference({"expected_nonce"}).issubset(
                        snap["gate_inputs"])
                    or type(snap["ocsp_der"]) is not bytes
                    or type(snap["ocsp_sha256"]) is not str
                    or not HEX64.fullmatch(snap["ocsp_sha256"])):
                return _deny("malformed-revocation-history-snapshot")
        previous_digest = _checkpoint(snapshots[0], "0" * 64, initial_sequence, "0" * 64)
        if previous_digest != expected_genesis_checkpoint_sha256:
            return _deny("independent-genesis-checkpoint-mismatch")
        last_number = succession._number(
            x509.load_der_x509_crl(snapshots[0]["gate_inputs"]["signed_crl_der"]))
        for i in range(1, len(snapshots)):
            before, after = snapshots[i - 1], snapshots[i]
            next_number = succession._number(
                x509.load_der_x509_crl(after["gate_inputs"]["signed_crl_der"]))
            # v3.0 permits jumps; v3.1 prohibits them to detect omitted
            # consecutive CRL releases under the pinned issuer policy.
            if next_number != last_number + 1:
                return _deny("missing-or-duplicated-crl-revision")
            verified = succession.verify_pinned_revocation_succession(
                before["gate_inputs"], before["ocsp_der"], before["ocsp_sha256"],
                after["gate_inputs"], after["ocsp_der"], after["ocsp_sha256"],
                transition_anchors[i - 1])
            if not verified["revocation_succession_valid"]:
                return _deny("revocation-history-transition-" + str(i) + "-" +
                             verified["reason"])
            previous_digest = _checkpoint(after, previous_digest,
                                          initial_sequence + i, transition_anchors[i - 1])
            last_number = next_number
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        return _deny("invalid-revocation-history-evidence-" + str(exc))
    if previous_digest != expected_terminal_checkpoint_sha256:
        return _deny("independent-terminal-checkpoint-mismatch")
    return {"revocation_history_valid": True, "split_view_detected": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "submitted-anchored-history-verified-no-global-completeness",
            "snapshot_count": len(snapshots),
            "terminal_checkpoint_sha256": previous_digest,
            "genesis_checkpoint_sha256": expected_genesis_checkpoint_sha256,
            "terminal_crl_number": last_number}


def inspect_revocation_split_view(history_a, history_b):
    """Report two independently pinned valid histories with a shared genesis.

    Conflicting terminal checkpoints are explicitly quarantined. No claim
    is made that additional unseen history or forks can be discovered.
    """
    if type(history_a) is not dict or type(history_b) is not dict:
        return _deny("invalid-independent-history-review-arguments")
    try:
        left = verify_revocation_history_checkpoints(**history_a)
        right = verify_revocation_history_checkpoints(**history_b)
        if not left["revocation_history_valid"] or not right["revocation_history_valid"]:
            return _deny("invalid-competing-revocation-history")
        if left["genesis_checkpoint_sha256"] != right["genesis_checkpoint_sha256"]:
            return _deny("competing-histories-do-not-share-genesis")
        # A longer valid history is a possible successor, not a split view.
        if (left["snapshot_count"] != right["snapshot_count"]
                or left["terminal_crl_number"] != right["terminal_crl_number"]):
            return _deny("competing-histories-at-different-revisions")
        if left["terminal_checkpoint_sha256"] == right["terminal_checkpoint_sha256"]:
            return _deny("no-independent-split-view-presented")
    except (TypeError, KeyError, ValueError):
        return _deny("invalid-independent-history-review-arguments")
    return {"revocation_history_valid": False, "split_view_detected": True,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined",
            "reason": "independently-pinned-conflicting-revocation-heads"}
