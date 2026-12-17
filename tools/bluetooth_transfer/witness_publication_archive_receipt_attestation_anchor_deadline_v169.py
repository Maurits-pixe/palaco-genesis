"""v16.9 supervised read-only transport, shared deadline across two endpoints.

The subprocess owns DNS, TCP, TLS and HTTP. Parent terminates it on timeout
and rejects late responses. No automatic retry or write. Process launch
and OS cleanup cannot be given a hard real-time guarantee. HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_publication_archive_receipt_attestation_anchor_transport_v168 import _get, MAX_WIRE, HOST, verify_intent, verify_readback

MAX_OUTPUT = 2 * ((MAX_WIRE + 2) // 3 * 4) + 128
ENDPOINT_FIELDS = {"host", "port", "cert_pin", "spki_pin"}


def _endpoint(value):
    if type(value) is not dict or set(value) != ENDPOINT_FIELDS:
        raise EvidenceRejected("exact configured endpoint required")
    host, port = value["host"], value["port"]
    if (type(host) is not str or not HOST.fullmatch(host) or ".." in host
            or type(port) is not int or not 1 <= port <= 65535):
        raise EvidenceRejected("invalid configured endpoint")
    check_hex(value["cert_pin"])
    check_hex(value["spki_pin"])
    return dict(value)


def _pair(first, second):
    a, b = _endpoint(first), _endpoint(second)
    if any(a[k] == b[k] for k in ("host", "cert_pin", "spki_pin")):
        raise EvidenceRejected("separate configured endpoints and TLS pins required")
    return a, b


def _query(service_id, ledger_id, challenge, intent_pin):
    for value in (service_id, ledger_id, challenge, intent_pin):
        check_hex(value)
    return urlencode(dict(service_id=service_id, ledger_id=ledger_id,
                          challenge=challenge, intent_digest=intent_pin))


def _budget(value):
    if type(value) not in (int, float) or not 0 < value <= 10:
        raise EvidenceRejected("invalid transport deadline")
    return value


def fetch_pair(first, second, service_id, ledger_id, challenge, intent_pin,
               timeout=10.0):
    """Retrieve both bounded responses in one supervised transport budget."""
    first, second = _pair(first, second)
    timeout = _budget(timeout)
    _query(service_id, ledger_id, challenge, intent_pin)
    request = serialize(dict(first=first, second=second, service_id=service_id,
                             ledger_id=ledger_id, challenge=challenge,
                             intent_pin=intent_pin, timeout=timeout))
    deadline = time.monotonic() + timeout
    try:
        completed = subprocess.run(
            [sys.executable, "-E", "-s", str(Path(__file__).resolve()), "--worker"],
            input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=max(0.001, deadline - time.monotonic()), check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EvidenceRejected("transport interrupted or deadline expired; no retry") from exc
    if (time.monotonic() >= deadline or completed.returncode != 0
            or not 0 < len(completed.stdout) <= MAX_OUTPUT):
        raise EvidenceRejected("transport failed or returned late evidence")
    try:
        doc = json.loads(completed.stdout)
        if type(doc) is not dict or set(doc) != {"receipt", "observation"}:
            raise ValueError("unexpected worker response")
        results = []
        for field in ("receipt", "observation"):
            encoded = doc[field]
            if type(encoded) is not str:
                raise ValueError("invalid wire encoding")
            raw = base64.b64decode(encoded, validate=True)
            if (not 0 < len(raw) <= MAX_WIRE
                    or base64.b64encode(raw).decode("ascii") != encoded):
                raise ValueError("invalid bounded wire bytes")
            results.append(raw)
        if time.monotonic() >= deadline:
            raise EvidenceRejected("late decoded response")
        return tuple(results)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("malformed transport worker response") from exc


def _worker():
    raw = sys.stdin.buffer.read(4097)
    doc = strictly_parse(raw, {"first", "second", "service_id", "ledger_id",
                                "challenge", "intent_pin", "timeout"})
    first, second = _pair(doc["first"], doc["second"])
    query = _query(doc["service_id"], doc["ledger_id"], doc["challenge"],
                   doc["intent_pin"])
    deadline = time.monotonic() + _budget(doc["timeout"])
    output = {}
    for field, endpoint in (("receipt", first), ("observation", second)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EvidenceRejected("shared deadline exceeded")
        response = _get(**endpoint, path="/v1/anchor/" + field + "?" + query,
                        timeout=remaining)
        output[field] = base64.b64encode(response).decode("ascii")
    sys.stdout.buffer.write(serialize(output))


def readback(*, first, second, service_id, ledger_id, issuer, observer,
             previous_receipt, raw, intent_pin, prior_head, prior_count,
             event, event_pin, original, event_nonce, intent_nonce, archivists,
             witnesses, timeout=10.0):
    """Reverify intent before transport; verify both signed responses afterwards."""
    first, second = _pair(first, second)
    _budget(timeout)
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
    check_hex(previous_receipt)
    challenge = secrets.token_hex(32)
    receipt, observation = fetch_pair(first, second, service_id, ledger_id,
                                     challenge, intent_pin, timeout)
    return verify_readback(observation, receipt, service_id=service_id,
                ledger_id=ledger_id, challenge=challenge,
                expected_head=approved["next_head"],
                expected_count=approved["next_count"], prior_head=prior_head,
                prior_count=prior_count, previous_receipt=previous_receipt,
                intent_pin=intent_pin, intent_nonce=intent_nonce, issuer=issuer,
                observer=observer, forbidden_ids=forbidden)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit(2)
    try:
        _worker()
    except Exception:
        raise SystemExit(1)
