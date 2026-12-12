"""v16.8 pinned HTTPS readback and independent signed observation.

Read-only client reference. No remote CAS submission or deployment. An
uncertain prior write must be reconciled, never automatically retried.
A signed observation is testimony, not physical custody. HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
import http.client
import re
import secrets
import ssl
import time
from urllib.parse import urlencode

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_attestation_anchor_cas_v167 import verify_receipt
from witness_publication_archive_receipt_attestation_anchor_recovery_v166 import verify_intent

VERSION = "PALACO-BT-CI-REMOTE-ANCHOR-READBACK-V1"
FIELDS = {"version", "service_id", "ledger_id", "challenge", "head", "count",
          "receipt_digest", "observer_id", "decision", "authorization", "signature"}
MAX_WIRE = 8192
HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")


def _body(service_id, ledger_id, challenge, head, count, receipt_pin, observer):
    for pin in (service_id, ledger_id, challenge, head, receipt_pin):
        check_hex(pin)
    if (type(count) is not int or not 1 <= count <= 10000
            or head == ZERO or receipt_pin == ZERO
            or not isinstance(observer, Ed25519PublicKey)):
        raise EvidenceRejected("invalid readback identity or anchor")
    return {"version": VERSION, "service_id": service_id, "ledger_id": ledger_id,
            "challenge": challenge, "head": head, "count": count,
            "receipt_digest": receipt_pin, "observer_id": public_id(observer),
            "decision": "HOLD", "authorization": "DENY"}


def sign_observation(service_id, ledger_id, challenge, head, count, receipt_pin, key):
    """Reference signer: caller is responsible for independently observing state."""
    if not isinstance(key, Ed25519PrivateKey):
        raise EvidenceRejected("invalid observer signing key")
    body = _body(service_id, ledger_id, challenge, head, count, receipt_pin, key.public_key())
    return serialize({**body, "signature": base64.b64encode(
        key.sign(serialize(body))).decode("ascii")})


def verify_readback(observation, receipt, *, service_id, ledger_id, challenge,
                    expected_head, expected_count, prior_head, prior_count,
                    previous_receipt, intent_pin, intent_nonce, issuer, observer,
                    forbidden_ids):
    if (not isinstance(issuer, Ed25519PublicKey)
            or not isinstance(observer, Ed25519PublicKey)
            or public_id(issuer) == public_id(observer)
            or public_id(observer) in forbidden_ids):
        raise EvidenceRejected("readback observer must be independently trusted")
    if (type(observation) is not bytes or not 0 < len(observation) <= MAX_WIRE
            or type(receipt) is not bytes or not 0 < len(receipt) <= MAX_WIRE):
        raise EvidenceRejected("invalid remote evidence size")
    doc = strictly_parse(observation, FIELDS)
    pin = digest(receipt)
    body = _body(service_id, ledger_id, challenge, expected_head,
                 expected_count, pin, observer)
    if (serialize(doc) != observation
            or serialize({k: v for k, v in doc.items() if k != "signature"}) != serialize(body)):
        raise EvidenceRejected("readback differs from independently expected successor")
    try:
        encoded = doc["signature"]
        if type(encoded) is not str:
            raise ValueError("invalid signature type")
        binary = base64.b64decode(encoded, validate=True)
        if len(binary) != 64 or base64.b64encode(binary).decode("ascii") != encoded:
            raise ValueError("invalid canonical signature")
        observer.verify(binary, serialize(body))
    except (InvalidSignature, TypeError, ValueError, binascii.Error) as exc:
        raise EvidenceRejected("readback signature invalid") from exc
    verified = verify_receipt(receipt, pin, service_id, ledger_id, issuer,
                              prior_head, prior_count, previous_receipt)
    if (verified["next_head"] != expected_head or verified["next_count"] != expected_count
            or verified["intent_digest"] != intent_pin or verified["intent_nonce"] != intent_nonce):
        raise EvidenceRejected("receipt refers to another intended transition")
    return {"status": "VERIFIED_SIGNED_REMOTE_READBACK_CLAIM",
            "head": expected_head, "count": expected_count, "receipt_digest": pin,
            "observation_digest": digest(observation), "decision": "HOLD",
            "authorization": "DENY"}


def _get(host, port, cert_pin, spki_pin, path, timeout=5.0):
    """Direct HTTPS GET, no redirects/proxies, pin before sending request."""
    for pin in (cert_pin, spki_pin):
        check_hex(pin)
    if (type(host) is not str or not HOST.fullmatch(host) or ".." in host
            or type(port) is not int or not 1 <= port <= 65535
            or type(timeout) not in (int, float) or not 0 < timeout <= 10
            or type(path) is not str or not path.startswith("/v1/anchor/")
            or any(c in path for c in ("\r", "\n", "#"))):
        raise EvidenceRejected("invalid configured endpoint")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    con = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    deadline = time.monotonic() + timeout
    try:
        con.connect()
        peer = con.sock.getpeercert(binary_form=True)
        if not peer or digest(peer) != cert_pin:
            raise EvidenceRejected("TLS certificate pin mismatch")
        public = x509.load_der_x509_certificate(peer).public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if digest(public) != spki_pin:
            raise EvidenceRejected("TLS SPKI pin mismatch")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EvidenceRejected("TLS deadline exceeded")
        con.sock.settimeout(remaining)
        con.request("GET", path, headers={"Accept": "application/json",
                    "Accept-Encoding": "identity", "Connection": "close"})
        response = con.getresponse()
        if (response.status != 200
                or response.headers.get_all("Content-Type") != ["application/json"]
                or response.headers.get_all("Transfer-Encoding")
                or response.headers.get_all("Content-Encoding")):
            raise EvidenceRejected("unexpected HTTP response metadata")
        lengths = response.headers.get_all("Content-Length")
        if (not lengths or len(lengths) != 1
                or not re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0])
                or int(lengths[0]) > MAX_WIRE):
            raise EvidenceRejected("missing or oversized response length")
        expected = int(lengths[0])
        chunks = bytearray()
        while len(chunks) < expected:
            if time.monotonic() >= deadline:
                raise EvidenceRejected("readback deadline exceeded")
            part = response.read1(min(1024, expected - len(chunks)))
            if not part:
                raise EvidenceRejected("truncated readback")
            chunks.extend(part)
        if time.monotonic() >= deadline:
            raise EvidenceRejected("readback deadline exceeded")
        return bytes(chunks)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise EvidenceRejected("remote state uncertain; no automatic retry") from exc
    finally:
        con.close()


def readback(*, host, port, cert_pin, spki_pin, observer_host, observer_port,
             observer_cert_pin, observer_spki_pin, service_id, ledger_id, issuer,
             observer, previous_receipt, raw, intent_pin, prior_head, prior_count,
             event, event_pin, original, event_nonce, intent_nonce, archivists,
             witnesses):
    """Verify signed original intent, then retrieve receipt and independent observation."""
    if (host == observer_host or cert_pin == observer_cert_pin
            or spki_pin == observer_spki_pin):
        raise EvidenceRejected("separate configured readback endpoint and TLS keys required")
    approved = verify_intent(raw, intent_pin, ledger_id, prior_head, prior_count,
                             event, event_pin, original, event_nonce, intent_nonce,
                             archivists, witnesses)
    forbidden = set(archivists) | set(witnesses) | set(original["trusted_auditors"])
    for side in (original["first"], original["second"]):
        forbidden.update(side["trusted_archivists"])
        forbidden.update(side["trusted_recipients"])
    if (not isinstance(issuer, Ed25519PublicKey)
            or not isinstance(observer, Ed25519PublicKey)
            or public_id(issuer) in forbidden or public_id(observer) in forbidden
            or public_id(issuer) == public_id(observer)):
        raise EvidenceRejected("remote roles overlap evidence roles")
    for value in (service_id, ledger_id, previous_receipt):
        check_hex(value)
    challenge = secrets.token_hex(32)
    query = urlencode({"service_id": service_id, "ledger_id": ledger_id,
                       "challenge": challenge, "intent_digest": intent_pin})
    receipt = _get(host, port, cert_pin, spki_pin, "/v1/anchor/receipt?" + query)
    observation = _get(observer_host, observer_port, observer_cert_pin,
                       observer_spki_pin, "/v1/anchor/observation?" + query)
    return verify_readback(observation, receipt, service_id=service_id, ledger_id=ledger_id,
                challenge=challenge, expected_head=approved["next_head"],
                expected_count=approved["next_count"], prior_head=prior_head,
                prior_count=prior_count, previous_receipt=previous_receipt,
                intent_pin=intent_pin, intent_nonce=intent_nonce, issuer=issuer,
                observer=observer, forbidden_ids=forbidden)
