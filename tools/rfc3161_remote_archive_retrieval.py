#!/usr/bin/env python3
"""PALACO v4.4 — pinned HTTPS external archive response and signed freshness.

Uses stdlib HTTPS with PKIX hostname checking, externally pinned leaf
SPKI, exact host allowlist, no redirects or proxy, strict body bounds,
then cryptographically binds external responses to the v4.3 challenge.
This is evidence from supplied independent roots, NOT globally
complete publication or objectively trusted UTC. GO-13 HOLD/DENY.
"""
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_spec = importlib.util.spec_from_file_location(
    "palaco_custody_challenge_v43",
    Path(__file__).with_name("rfc3161_archive_receipt_custody_challenge.py"))
custody = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(custody)
registry = custody.registry

DOMAIN = b"PALACO-ARCHIVE-RETRIEVAL-FRESHNESS-V4.4\x00"
MAX_RESPONSE_BYTES = 8192
MAX_AGE_SECONDS = 3600
MAX_ARCHIVES = 8
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
CLAIM_FIELDS = frozenset({
    "schema_version", "archive_id", "custody_challenge_sha256",
    "challenge_nonce_sha256", "terminal_receipt_sha256",
    "receipt_sequence_digest_sha256", "observed_at_unix",
    "request_nonce_sha256"})
RESPONSE_FIELDS = frozenset({"claim", "signature_hex"})


def _deny(reason):
    return {"remote_archive_freshness_valid": False, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "quarantined", "reason": reason}


def _endpoint(url):
    if type(url) is not str or len(url) > 1024:
        raise ValueError("invalid-endpoint")
    p = urlsplit(url)
    if (p.scheme != "https" or p.username is not None
            or p.password is not None or p.query or p.fragment
            or p.port not in (None, 443) or not p.hostname
            or p.hostname != p.hostname.lower()
            or not HOST_RE.fullmatch(p.hostname)
            or ".." in p.hostname or p.hostname.startswith(".")
            or p.hostname.endswith(".")
            or not p.path.startswith("/") or "//" in p.path
            or not p.path.endswith("/v4.4/receipt.json")
            or "%2f" in p.path.lower() or "%" in p.path
            or p.hostname in ("localhost", "localhost.localdomain")
            or p.hostname.endswith(".local")
            or p.hostname.endswith(".internal")):
        raise ValueError("unapproved-external-archive-endpoint")
    try:
        ipaddress.ip_address(p.hostname)
    except ValueError:
        pass
    else:
        raise ValueError("numeric-archive-host-denied")
    return p.hostname, p.path


def retrieve_pinned_archive_response(url, expected_spki_sha256):
    """Actual HTTPS GET: PKIX validated, pinned leaf SPKI, bounded, no redirects.

    Trusted endpoint allowlist, DNS/IP routing and CA store policy
    must be controlled by the caller's separate deployment boundary.
    DNS may resolve to private network resources; never call this with
    attacker-controlled hostnames.
    """
    if (type(expected_spki_sha256) is not str
            or not registry.HEX64.fullmatch(expected_spki_sha256)):
        raise ValueError("missing-independent-server-spki-pin")
    host, path = _endpoint(url)
    connection = http.client.HTTPSConnection(
        host, port=443, timeout=5,
        context=ssl.create_default_context())
    try:
        connection.request("GET", path, headers={
            "Accept": "application/json",
            "Connection": "close",
            "Cache-Control": "no-store",
            "User-Agent": "PALACO-archive-audit-v4.4"})
        sock = connection.sock
        if sock is None:
            raise ValueError("missing-verified-tls-connection")
        cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        if hashlib.sha256(spki).hexdigest() != expected_spki_sha256:
            raise ValueError("independent-tls-spki-pin-mismatch")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("non-success-archive-http-status")
        media = response.getheader("Content-Type", "")
        if media.lower().strip() != "application/json":
            raise ValueError("invalid-archive-content-type")
        length = response.getheader("Content-Length")
        if length is not None and (not length.isdecimal()
                                   or int(length) > MAX_RESPONSE_BYTES):
            raise ValueError("unbounded-archive-content-length")
        if response.getheader("Content-Encoding") not in (None, "identity"):
            raise ValueError("compressed-archive-response-denied")
        if response.getheader("Transfer-Encoding") is not None:
            raise ValueError("transfer-encoded-archive-response-denied")
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if not body or len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("invalid-archive-response-size")
        if length is not None and len(body) != int(length):
            raise ValueError("truncated-archive-response")
        return body
    finally:
        connection.close()


def verify_independent_remote_archive_freshness(
        custody_inputs, archive_endpoints, trusted_archive_keys,
        archive_organizations, revoked_archives,
        expected_spki_pins, externally_authenticated_now_unix,
        request_nonce_sha256, fetcher=None):
    """Retrieves two independent signed archive confirmations.

    fetcher is test-only deterministic transport injection. Production
    should use the default HTTPS retriever, never arbitrary untrusted
    transport. Identity/time/pins must be authenticated externally.
    """
    if (type(custody_inputs) is not dict or set(custody_inputs) != custody.ARGS
            or type(archive_endpoints) is not dict
            or not 2 <= len(archive_endpoints) <= MAX_ARCHIVES
            or type(trusted_archive_keys) is not dict
            or type(archive_organizations) is not dict
            or type(revoked_archives) not in (set, frozenset)
            or type(expected_spki_pins) is not dict
            or type(externally_authenticated_now_unix) is not int
            or not 1 <= externally_authenticated_now_unix <= 253402300799
            or type(request_nonce_sha256) is not str
            or not registry.HEX64.fullmatch(request_nonce_sha256)):
        return _deny("invalid-external-archive-freshness-policy")
    upstream = custody.verify_independent_archive_receipt_custody(**custody_inputs)
    if not upstream["archive_receipt_custody_valid"]:
        return _deny("invalid-archive-custody-" + upstream["reason"])
    if fetcher is None:
        fetcher = retrieve_pinned_archive_response
    seen_keys, seen_orgs, receipts = set(), set(), []
    for archive_id, endpoint in sorted(archive_endpoints.items()):
        if (type(archive_id) is not str or not registry.ID.fullmatch(archive_id)
                or archive_id in revoked_archives):
            return _deny("invalid-or-revoked-external-archive")
        key = trusted_archive_keys.get(archive_id)
        org = archive_organizations.get(archive_id)
        pin = expected_spki_pins.get(archive_id)
        if (type(key) is not str or not registry.HEX64.fullmatch(key)
                or type(org) is not str or not registry.ID.fullmatch(org)
                or type(pin) is not str or not registry.HEX64.fullmatch(pin)
                or key in seen_keys or org in seen_orgs):
            return _deny("untrusted-or-nonindependent-external-archive")
        try:
            _endpoint(endpoint)
            raw = fetcher(endpoint, pin)
            if type(raw) is not bytes or not 1 <= len(raw) <= MAX_RESPONSE_BYTES:
                return _deny("invalid-retrieved-archive-response-size")
            parsed = json.loads(raw.decode("utf-8"))
            if (type(parsed) is not dict or set(parsed) != RESPONSE_FIELDS
                    or registry._canonical(parsed) != raw):
                return _deny("noncanonical-retrieved-archive-response")
            claim, signature = parsed["claim"], parsed["signature_hex"]
            if (type(claim) is not dict or set(claim) != CLAIM_FIELDS
                    or claim["schema_version"] != "4.4.0"
                    or claim["archive_id"] != archive_id
                    or claim["custody_challenge_sha256"] !=
                    upstream["custody_challenge_sha256"]
                    or claim["challenge_nonce_sha256"] !=
                    upstream["challenge_nonce_sha256"]
                    or claim["terminal_receipt_sha256"] !=
                    upstream["terminal_receipt_sha256"]
                    or claim["receipt_sequence_digest_sha256"] !=
                    upstream["receipt_sequence_digest_sha256"]
                    or claim["request_nonce_sha256"] != request_nonce_sha256
                    or type(claim["observed_at_unix"]) is not int
                    or not externally_authenticated_now_unix - MAX_AGE_SECONDS
                    <= claim["observed_at_unix"] <= externally_authenticated_now_unix
                    or type(signature) is not str
                    or not registry.HEX128.fullmatch(signature)):
                return _deny("archive-freshness-or-evidence-binding-mismatch")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(signature), DOMAIN + registry._canonical(claim))
        except (ValueError, KeyError, TypeError, UnicodeError, InvalidSignature,
                OSError, ssl.SSLError, http.client.HTTPException) as exc:
            return _deny("unverified-external-archive-" + type(exc).__name__)
        seen_keys.add(key)
        seen_orgs.add(org)
        receipts.append({
            "archive_id": archive_id,
            "response_sha256": hashlib.sha256(DOMAIN + raw).hexdigest(),
            "claimed_observed_at_unix": claim["observed_at_unix"]})
    return {"remote_archive_freshness_valid": True, "rfc3161_validated": False,
            "historical_signing_time_proven": False,
            "authorization_granted": False, "release_gate": "HOLD",
            "state": "pending-review",
            "reason": "two-remote-signed-freshness-claims-no-trusted-clock-or-global-completeness",
            "archive_count": len(receipts),
            "custody_challenge_sha256": upstream["custody_challenge_sha256"],
            "request_nonce_sha256": request_nonce_sha256,
            "terminal_receipt_sha256": upstream["terminal_receipt_sha256"],
            "archive_receipts": receipts}
