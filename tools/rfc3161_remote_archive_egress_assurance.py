#!/usr/bin/env python3
"""PALACO v4.5 — separately governed archive trust and pinned-IP HTTPS egress.

An independent two-governor Ed25519 policy binds exact archive names,
URLs, signing keys, organizations, TLS SPKI pins, and PUBLIC IP allowlists.
Resolve exactly once; reject any unsafe/unlisted DNS answer, then dial
the validated numeric IP directly while retaining original DNS SNI and
PKIX hostname verification. Reverify complete v4.4 signed freshness.
Read-only evidence; GO-13 HOLD/DENY. No global custody/time proof.
"""
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import socket
import ssl
from pathlib import Path
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_remote_archive_v44",
    Path(__file__).with_name("rfc3161_remote_archive_retrieval.py"))
remote = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(remote)
registry = remote.registry

DOMAIN = b"PALACO-REMOTE-ARCHIVE-EGRESS-TRUST-POLICY-V4.5\x00"
MAX_POLICY_BYTES = 8192
MAX_IPS_PER_ARCHIVE = 8
POLICY_FIELDS = frozenset({
    "schema_version", "archive_endpoints", "archive_signing_keys",
    "archive_organizations", "archive_tls_spki_sha256", "archive_ip_allowlists",
    "revoked_archives"})
TRUST_FIELDS = frozenset({
    "raw_trust_policy", "expected_trust_policy_sha256", "governance_signatures",
    "governance_keys", "governance_organizations", "revoked_governors"})
MAX_GOVERNORS = 16


def _deny(reason):
    return {"remote_archive_egress_trust_valid": False,
            "remote_archive_freshness_valid": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _public_address(value):
    if type(value) is not str:
        raise ValueError("invalid-network-address-type")
    parsed = ipaddress.ip_address(value)
    if (str(parsed) != value or not parsed.is_global
            or parsed.is_multicast or parsed.is_reserved
            or parsed.is_unspecified):
        raise ValueError("nonpublic-or-noncanonical-archive-address")
    return str(parsed)


def _validated_allowlists(policy):
    archives = policy["archive_endpoints"]
    if not 2 <= len(archives) <= remote.MAX_ARCHIVES:
        raise ValueError("invalid-archive-count")
    for field in ("archive_signing_keys", "archive_organizations",
                  "archive_tls_spki_sha256", "archive_ip_allowlists"):
        if type(policy[field]) is not dict or set(policy[field]) != set(archives):
            raise ValueError("inconsistent-archive-trust-roster")
    for aid, endpoint in archives.items():
        if type(aid) is not str or not registry.ID.fullmatch(aid):
            raise ValueError("invalid-archive-id")
        remote._endpoint(endpoint)
        ips = policy["archive_ip_allowlists"][aid]
        if (type(ips) is not list or not 1 <= len(ips) <= MAX_IPS_PER_ARCHIVE
                or len(ips) != len(set(ips))):
            raise ValueError("invalid-archive-ip-allowlist")
        for address in ips:
            _public_address(address)
        for field in ("archive_signing_keys", "archive_tls_spki_sha256"):
            value = policy[field][aid]
            if type(value) is not str or not registry.HEX64.fullmatch(value):
                raise ValueError("invalid-archive-key-or-spki-pin")
        org = policy["archive_organizations"][aid]
        if type(org) is not str or not registry.ID.fullmatch(org):
            raise ValueError("invalid-archive-organization")
    revoked = policy["revoked_archives"]
    if (type(revoked) is not list or len(revoked) != len(set(revoked))
            or any(type(aid) is not str or not registry.ID.fullmatch(aid)
                   for aid in revoked)):
        raise ValueError("invalid-archive-revocation-list")


def verify_governed_remote_archive_trust(
        raw_trust_policy, expected_trust_policy_sha256,
        governance_signatures, governance_keys,
        governance_organizations, revoked_governors):
    """Authenticate and pin the exact archive roster, endpoints, and public IPs."""
    if (type(raw_trust_policy) is not bytes
            or not 1 <= len(raw_trust_policy) <= MAX_POLICY_BYTES
            or type(expected_trust_policy_sha256) is not str
            or not registry.HEX64.fullmatch(expected_trust_policy_sha256)
            or type(governance_signatures) is not list
            or not 2 <= len(governance_signatures) <= MAX_GOVERNORS
            or type(governance_keys) is not dict
            or type(governance_organizations) is not dict
            or type(revoked_governors) not in (set, frozenset)):
        return _deny("invalid-governed-archive-trust-policy")
    try:
        p = json.loads(raw_trust_policy.decode("utf-8"))
        if (type(p) is not dict or set(p) != POLICY_FIELDS
                or registry._canonical(p) != raw_trust_policy
                or p["schema_version"] != "4.5.0"):
            return _deny("noncanonical-archive-trust-policy")
        _validated_allowlists(p)
    except (ValueError, KeyError, TypeError, UnicodeError, RecursionError,
            OverflowError) as exc:
        return _deny("invalid-archive-trust-roster-" + type(exc).__name__)
    digest = hashlib.sha256(DOMAIN + raw_trust_policy).hexdigest()
    if digest != expected_trust_policy_sha256:
        return _deny("independent-archive-trust-policy-pin-mismatch")
    seen_ids, seen_keys, seen_orgs = set(), set(), set()
    for entry in governance_signatures:
        if type(entry) is not dict or set(entry) != {"governor_id", "signature_hex"}:
            return _deny("malformed-archive-trust-governor")
        gid, sig = entry["governor_id"], entry["signature_hex"]
        if (type(gid) is not str or not registry.ID.fullmatch(gid)
                or type(sig) is not str or not registry.HEX128.fullmatch(sig)
                or gid in seen_ids or gid in revoked_governors):
            return _deny("invalid-or-revoked-archive-trust-governor")
        key = governance_keys.get(gid)
        org = governance_organizations.get(gid)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)):
            return _deny("missing-authenticated-archive-trust-governor")
        if (key in seen_keys or org in seen_orgs
                or key in p["archive_signing_keys"].values()
                or org in p["archive_organizations"].values()):
            return _deny("nonindependent-archive-trust-governor")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), DOMAIN + raw_trust_policy)
        except (ValueError, InvalidSignature):
            return _deny("invalid-archive-trust-governance-signature")
        seen_ids.add(gid)
        seen_keys.add(key)
        seen_orgs.add(org)
    if len(seen_orgs) < 2:
        return _deny("insufficient-independent-archive-governance")
    return {"archive_trust_policy_valid": True, "policy_sha256": digest,
            "archive_count": len(p["archive_endpoints"]),
            "policy": p, "authorization_granted": False,
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "release_gate": "HOLD", "state": "pending-review"}


def _resolve_pinned_address(hostname, approved_addresses, resolver=socket.getaddrinfo):
    """Reject mixed unsafe DNS answers and pin one vetted address for the dial."""
    answers = resolver(hostname, 443, type=socket.SOCK_STREAM,
                       proto=socket.IPPROTO_TCP)
    if not answers or len(answers) > 32:
        raise ValueError("missing-or-unbounded-dns-response")
    approved = set(approved_addresses)
    candidates = set()
    for family, socktype, proto, canonname, sockaddr in answers:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise ValueError("unsupported-dns-address-family")
        candidate = _public_address(sockaddr[0])
        if candidate not in approved:
            raise ValueError("dns-answer-not-independently-allowlisted")
        candidates.add(candidate)
    if not candidates:
        raise ValueError("empty-validated-dns-addresses")
    return sorted(candidates)[0]


class _PinnedAddressHTTPSConnection(http.client.HTTPSConnection):
    """Socket dial uses validated numeric IP; TLS SNI and PKIX use DNS name."""
    def __init__(self, hostname, pinned_ip, timeout=5):
        self.pinned_ip = _public_address(pinned_ip)
        super().__init__(hostname, 443, timeout=timeout,
                         context=ssl.create_default_context())

    def connect(self):
        raw = socket.create_connection((self.pinned_ip, 443), self.timeout,
                                       self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def retrieve_egress_guarded_response(
        endpoint, expected_spki_sha256, approved_addresses,
        resolver=socket.getaddrinfo, connection_factory=None):
    """One DNS resolution, one pinned IP dial, strict PKIX + SPKI + HTTP."""
    if type(expected_spki_sha256) is not str or not registry.HEX64.fullmatch(expected_spki_sha256):
        raise ValueError("missing-independent-server-spki-pin")
    host, path = remote._endpoint(endpoint)
    selected = _resolve_pinned_address(host, approved_addresses, resolver=resolver)
    connection_factory = connection_factory or _PinnedAddressHTTPSConnection
    conn = connection_factory(host, selected)
    try:
        conn.request("GET", path, headers={
            "Accept": "application/json", "Connection": "close",
            "Cache-Control": "no-store", "User-Agent": "PALACO-egress-audit-v4.5"})
        sock = conn.sock
        if sock is None:
            raise ValueError("unverified-tls-transport")
        cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        if hashlib.sha256(spki).hexdigest() != expected_spki_sha256:
            raise ValueError("independent-tls-spki-pin-mismatch")
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("unapproved-http-status-or-redirect")
        if response.getheader("Content-Type", "").lower().strip() != "application/json":
            raise ValueError("unapproved-archive-mime-type")
        length = response.getheader("Content-Length")
        if length is not None and (not length.isdecimal()
                                   or int(length) > remote.MAX_RESPONSE_BYTES):
            raise ValueError("unbounded-archive-content-length")
        if response.getheader("Transfer-Encoding") is not None:
            raise ValueError("transfer-encoded-response-denied")
        if response.getheader("Content-Encoding") not in (None, "identity"):
            raise ValueError("compressed-response-denied")
        body = response.read(remote.MAX_RESPONSE_BYTES + 1)
        if not body or len(body) > remote.MAX_RESPONSE_BYTES:
            raise ValueError("unbounded-archive-response")
        if length is not None and len(body) != int(length):
            raise ValueError("truncated-archive-response")
        return body
    finally:
        conn.close()


def verify_governed_archive_egress_and_freshness(
        remote_inputs, trust_inputs, resolver=None, test_transport=None):
    """Only trusted exact policy can authorize attempted egress; never releases."""
    if (type(remote_inputs) is not dict or type(trust_inputs) is not dict
            or set(trust_inputs) != TRUST_FIELDS
            or set(remote_inputs) != {
                "custody_inputs", "archive_endpoints", "trusted_archive_keys",
                "archive_organizations", "revoked_archives", "expected_spki_pins",
                "externally_authenticated_now_unix", "request_nonce_sha256"}):
        return _deny("invalid-governed-egress-inputs")
    trusted = verify_governed_remote_archive_trust(**trust_inputs)
    if not trusted.get("archive_trust_policy_valid"):
        return _deny("independent-trust-policy-" + trusted["reason"])
    p = trusted["policy"]
    for field, policy_field in (
        ("archive_endpoints", "archive_endpoints"),
        ("trusted_archive_keys", "archive_signing_keys"),
        ("archive_organizations", "archive_organizations"),
        ("expected_spki_pins", "archive_tls_spki_sha256")):
        if remote_inputs[field] != p[policy_field]:
            return _deny("unapproved-archive-network-trust-substitution")
    if remote_inputs["revoked_archives"] != set(p["revoked_archives"]):
        return _deny("unapproved-archive-revocation-substitution")
    chosen_resolver = socket.getaddrinfo if resolver is None else resolver

    def transport(endpoint, pin):
        for aid, url in p["archive_endpoints"].items():
            if url == endpoint and p["archive_tls_spki_sha256"][aid] == pin:
                approved = p["archive_ip_allowlists"][aid]
                if test_transport is not None:
                    # Test injection is deliberately not a production proof.
                    host, _ = remote._endpoint(endpoint)
                    ip = _resolve_pinned_address(host, approved, resolver=chosen_resolver)
                    return test_transport(endpoint, pin, ip)
                return retrieve_egress_guarded_response(
                    endpoint, pin, approved, resolver=chosen_resolver)
        raise ValueError("non-allowlisted-egress-request")

    result = remote.verify_independent_remote_archive_freshness(
        **remote_inputs, fetcher=transport)
    if not result["remote_archive_freshness_valid"]:
        return _deny("archive-egress-or-freshness-" + result["reason"])
    return {"remote_archive_egress_trust_valid": True,
            "remote_archive_freshness_valid": True,
            "archive_trust_policy_sha256": trusted["policy_sha256"],
            "archive_count": result["archive_count"],
            "archive_receipts": result["archive_receipts"],
            "rfc3161_validated": False, "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "pinned-ip-egress-policy-and-signed-freshness-verified-no-complete-history"}
