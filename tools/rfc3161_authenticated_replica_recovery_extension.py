#!/usr/bin/env python3
"""PALACO v5.6: pinned external retrieval and signed descendant review; HOLD only."""
import base64
import copy
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import ssl
from pathlib import Path
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_replica_v55",
    Path(__file__).with_name("rfc3161_replica_retrieval_recovery_ancestry.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
replica = base.replica
registry = replica.registry
custody = replica.incident.custody
DOMAIN = b"PALACO-REMOTE-INCIDENT-REPLICA-V5.6\x00"
POLICY_DOMAIN = b"PALACO-REMOTE-REPLICA-POLICY-V5.6\x00"
EXT_DOMAIN = b"PALACO-SIGNED-RECOVERY-EXTENSION-V5.6\x00"
REVIEW_DOMAIN = b"PALACO-RECOVERY-EXTENSION-REVIEWERS-V5.6\x00"
MAX_RESPONSE = ((base.MAX_SNAPSHOT_BYTES + 2) // 3) * 4 + 8192
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")


def _deny(reason):
    return {**base._deny(reason), "authenticated_remote_replica_retrieval_valid": False,
            "signed_recovery_extension_valid": False}


def _hex(value):
    return type(value) is str and registry.HEX64.fullmatch(value) is not None


def _digest(domain, value):
    return hashlib.sha256(domain + registry._canonical(value)).hexdigest()


def _endpoint(entry):
    if (type(entry) is not dict or set(entry) != {"host", "ipv4", "spki_sha256"}
            or type(entry["host"]) is not str or len(entry["host"]) > 253
            or not HOST.fullmatch(entry["host"])
            or entry["host"].endswith((".local", ".internal", ".localhost", ".test"))
            or not _hex(entry["spki_sha256"]) or type(entry["ipv4"]) is not str):
        raise ValueError("invalid-pinned-endpoint")
    ip = ipaddress.IPv4Address(entry["ipv4"])
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("nonpublic-pinned-ip")
    # Numeric hostnames are forbidden even though DNS is not consulted.
    if not any(c.isalpha() for c in entry["host"].split(".")[-1]):
        raise ValueError("numeric-host")
    return entry["host"], str(ip), entry["spki_sha256"]


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, pin):
        super().__init__(host, port=443, timeout=5,
                         context=ssl.create_default_context())
        self.ip, self.pin = ip, pin

    def connect(self):
        raw = socket.create_connection((self.ip, 443), timeout=5)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            cert = x509.load_der_x509_certificate(self.sock.getpeercert(binary_form=True))
            spki = cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            if hashlib.sha256(spki).hexdigest() != self.pin:
                raise ValueError("server-spki-pin-mismatch")
        except BaseException:
            if self.sock is not None:
                self.sock.close()
                self.sock = None
            raw.close()
            raise


def _retrieve(endpoint, nonce):
    host, ip, pin = _endpoint(endpoint)
    if not _hex(nonce):
        raise ValueError("invalid-request-nonce")
    conn = _PinnedHTTPS(host, ip, pin)
    try:
        # connect() authenticates both hostname and leaf SPKI before sending GET.
        conn.request("GET", "/v5.6/incident-snapshot.json?challenge=" + nonce,
                     headers={"Accept": "application/json", "Connection": "close",
                              "Cache-Control": "no-store"})
        response = conn.getresponse()
        if (response.status != 200
                or response.headers.get_all("Content-Type") != ["application/json"]
                or response.headers.get_all("Content-Encoding") not in (None, ["identity"])
                or response.headers.get_all("Transfer-Encoding") is not None):
            raise ValueError("unapproved-replica-http-response")
        lengths = response.headers.get_all("Content-Length")
        if (lengths is None or len(lengths) != 1
                or not lengths[0].isascii() or not lengths[0].isdecimal()
                or len(lengths[0]) > 9 or not 1 <= int(lengths[0]) <= MAX_RESPONSE):
            raise ValueError("unbounded-replica-response")
        body = response.read(int(lengths[0]))
        if len(body) != int(lengths[0]):
            raise ValueError("truncated-replica-response")
        return body
    finally:
        conn.close()


def _policy(args, endpoints):
    return {"endpoints": endpoints, "keys": args["replica_keys"],
            "organizations": args["replica_organizations"],
            "revoked": sorted(args["revoked_replicas"])}


def _claim(rid, args, policy_pin, nonce):
    return {"schema_version": "5.6.0", "replica_id": rid,
            "policy_sha256": policy_pin, "request_nonce_sha256": nonce,
            "receipt_challenge_nonce_sha256": args["challenge_nonce_sha256"],
            "ledger_head_sha256": args["expected_ledger_head_sha256"],
            "ledger_entry_count": args["expected_ledger_entry_count"],
            "ledger_snapshot_sha256": args["expected_snapshot_sha256"]}


def verify_authenticated_remote_replicas(replica_inputs, endpoints, expected_policy_sha256):
    """GET actual bytes with per-request challenges; externally authorized pins required."""
    return _verify_remote(replica_inputs, endpoints, expected_policy_sha256)


def _verify_remote(replica_inputs, endpoints, expected_policy_sha256,
                   reserved_nonces=None, verified_receipts=None):
    """Internal shared path; persistent caller reserves nonces before invoking."""
    try:
        if type(replica_inputs) is not dict or type(endpoints) is not dict or not _hex(
                expected_policy_sha256):
            return _deny("invalid-remote-replica-policy")
        args, endpoints = copy.deepcopy(replica_inputs), copy.deepcopy(endpoints)
        checked = replica.verify_independent_incident_replica_receipts(**args)
        if not checked["independent_incident_replication_valid"]:
            return _deny("unverified-replica-receipts")
        if set(endpoints) != set(args["replica_keys"]) or _digest(
                POLICY_DOMAIN, _policy(args, endpoints)) != expected_policy_sha256:
            return _deny("remote-replica-policy-pin-mismatch")
        validated = [_endpoint(endpoints[rid]) for rid in sorted(endpoints)]
        if any(len({item[i] for item in validated}) != len(validated) for i in range(3)):
            return _deny("shared-replica-network-or-tls-identity")
        for rid in sorted(endpoints):
            nonce = (secrets.token_hex(32) if reserved_nonces is None
                     else reserved_nonces[rid])
            raw = _retrieve(endpoints[rid], nonce)
            if type(raw) is not bytes or not 1 <= len(raw) <= MAX_RESPONSE:
                return _deny("unbounded-retrieved-replica")
            response = json.loads(raw.decode("utf-8"))
            if (type(response) is not dict or set(response) != {
                    "claim", "signature_hex", "snapshot_base64"}
                    or registry._canonical(response) != raw):
                return _deny("malformed-remote-replica-response")
            expected = _claim(rid, args, expected_policy_sha256, nonce)
            if (registry._canonical(response["claim"]) != registry._canonical(expected)
                    or type(response["signature_hex"]) is not str
                    or not registry.HEX128.fullmatch(response["signature_hex"])
                    or type(response["snapshot_base64"]) is not str):
                return _deny("remote-replica-challenge-or-binding-mismatch")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(args["replica_keys"][rid])).verify(
                bytes.fromhex(response["signature_hex"]),
                DOMAIN + registry._canonical(expected))
            snapshot = base64.b64decode(response["snapshot_base64"], validate=True)
            if (not 1 <= len(snapshot) <= base.MAX_SNAPSHOT_BYTES
                    or base64.b64encode(snapshot).decode("ascii") != response["snapshot_base64"]
                    or hashlib.sha256(replica.SNAPSHOT_DOMAIN + snapshot).hexdigest()
                    != checked["ledger_snapshot_sha256"]):
                return _deny("remote-replica-content-mismatch")
            if verified_receipts is not None:
                verified_receipts[rid] = {
                    "claim": expected, "signature_hex": response["signature_hex"],
                    "response_sha256": hashlib.sha256(raw).hexdigest(),
                    "snapshot_bytes": len(snapshot)}
        return {**_deny("authenticated-retrieval-no-durable-custody-or-release-proof"),
                "authenticated_remote_replica_retrieval_valid": True,
                "retrieved_replica_count": len(endpoints),
                "ledger_snapshot_sha256": checked["ledger_snapshot_sha256"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidSignature,
            RecursionError, OverflowError, sqlite3.Error, http.client.HTTPException):
        return _deny("invalid-or-unavailable-authenticated-replica")


def _review_policy(keys, organizations, revoked):
    return {"keys": keys, "organizations": organizations, "revoked": sorted(revoked)}


def _extension_claim(prior, candidate, nonce, reviewer_pin):
    return {"schema_version": "5.6.0",
            "baseline_recovery_sha256": prior["terminal_recovery_sha256"],
            "baseline_publication_sha256": prior["terminal_publication_sha256"],
            "candidate_checkpoint_sha256": candidate["checkpoint_sha256"],
            "candidate_terminal_publication_sha256": candidate["terminal_publication_sha256"],
            "candidate_publication_count": candidate["publication_count"],
            "challenge_nonce_sha256": nonce, "reviewer_policy_sha256": reviewer_pin}


def verify_signed_recovery_extension(baseline_inputs, candidate_inputs,
                                     nonce, reviewer_pin, keys, organizations,
                                     revoked, raw_statement, signatures):
    """Separate descendant review, preserving the exact original v5.3 incident pin."""
    try:
        if (type(baseline_inputs) is not dict or type(candidate_inputs) is not dict
                or not _hex(nonce) or not _hex(reviewer_pin)
                or type(keys) is not dict or type(organizations) is not dict
                or type(revoked) not in (set, frozenset)
                or not 2 <= len(keys) <= 8 or set(keys) != set(organizations)
                or type(signatures) is not dict or set(signatures) != set(keys)
                or type(raw_statement) is not bytes or not 1 <= len(raw_statement) <= 4096):
            return _deny("invalid-extension-review-policy")
        args, candidate_inputs = copy.deepcopy(baseline_inputs), copy.deepcopy(candidate_inputs)
        keys, organizations, revoked, signatures = (dict(keys), dict(organizations),
                                                    set(revoked), dict(signatures))
        if _digest(REVIEW_DOMAIN, _review_policy(keys, organizations, revoked)) != reviewer_pin:
            return _deny("extension-reviewer-pin-mismatch")
        prior = base.verify_recovery_candidate_ancestry(args)
        if not prior["recovery_candidate_ancestry_valid"]:
            return _deny("unverified-baseline-recovery")
        candidate = custody.verify_independent_cross_archive_publication_custody(**candidate_inputs)
        if not candidate["publication_custody_freshness_valid"]:
            return _deny("unverified-extension-custody")
        old_inputs = args["recovery_entries"][-1]["v53_inputs"]["candidate_custody_inputs"]
        old_history = old_inputs["checkpoint_inputs"]["history_inputs"]
        new_history = candidate_inputs["checkpoint_inputs"]["history_inputs"]
        old = base.history.verify_historical_egress_publication_and_witness_chain(**old_history)
        new = base.history.verify_historical_egress_publication_and_witness_chain(**new_history)
        n = len(old_history["publications"])
        if (not old["egress_publication_history_valid"] or not new["egress_publication_history_valid"]
                or not base._extends(old, new) or len(new_history["publications"]) <= n
                or new_history["publications"][:n] != old_history["publications"]
                or old["terminal_publication_sha256"] != prior["terminal_publication_sha256"]
                or new["terminal_publication_sha256"] != candidate["terminal_publication_sha256"]):
            return _deny("extension-is-not-strict-authenticated-descendant")
        if raw_statement != registry._canonical(_extension_claim(prior, candidate, nonce, reviewer_pin)):
            return _deny("extension-statement-binding-mismatch")
        prohibited_keys, prohibited_orgs = set(args["recovery_keys"].values()), set(
            args["recovery_organizations"].values())
        for entry in args["recovery_entries"]:
            recovery = entry["v53_inputs"]
            prohibited_keys.update(recovery["recovery_public_keys"].values())
            prohibited_orgs.update(recovery["recovery_organizations"].values())
        for inputs in [candidate_inputs] + [
                e["v53_inputs"]["candidate_custody_inputs"] for e in args["recovery_entries"]]:
            checkpoint = inputs["checkpoint_inputs"]
            prohibited_keys.update(inputs["trusted_archive_keys"].values())
            prohibited_orgs.update(inputs["archive_organizations"].values())
            prohibited_keys.update(checkpoint["witness_public_keys"].values())
            prohibited_orgs.update(checkpoint["witness_organizations"].values())
            for package in checkpoint["history_inputs"]["publications"]:
                prohibited_keys.update(package["publication_keys"].values())
                prohibited_orgs.update(package["publication_organizations"].values())
                for field in ("raw_historical_roster", "raw_proposed_roster"):
                    roster = base.history.publication._decode_roster(package[field])
                    prohibited_keys.update(m["public_key_hex"] for m in roster["members"].values())
                    prohibited_orgs.update(m["organization_id"] for m in roster["members"].values())
        for sid, key in keys.items():
            org, sig = organizations[sid], signatures[sid]
            if (type(sid) is not str or not registry.ID.fullmatch(sid) or sid in revoked
                    or not _hex(key) or key in prohibited_keys or type(org) is not str
                    or not registry.ID.fullmatch(org) or org in prohibited_orgs
                    or type(sig) is not str or not registry.HEX128.fullmatch(sig)):
                return _deny("nonindependent-or-revoked-extension-reviewer")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), EXT_DOMAIN + raw_statement)
            prohibited_keys.add(key)
            prohibited_orgs.add(org)
        return {**_deny("signed-descendant-reviewed-no-quarantine-release"),
                "signed_recovery_extension_valid": True,
                "extension_sha256": hashlib.sha256(EXT_DOMAIN + raw_statement).hexdigest(),
                "terminal_publication_sha256": new["terminal_publication_sha256"],
                "added_publication_count": len(new_history["publications"]) - n}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidSignature,
            RecursionError, OverflowError, sqlite3.Error):
        return _deny("invalid-signed-recovery-extension")
