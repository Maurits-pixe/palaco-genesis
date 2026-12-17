# Bluetooth v16.8 — authenticated read-only anchor transport

Reference HTTPS GET client only; no server or remote CAS mutation. Direct
TLS with CA and hostname verification, TLS 1.2 minimum, exact leaf DER
and SPKI SHA-256 pins checked before sending request. No redirect, proxy,
automatic retry, compression or chunked body. Bounded response length
and socket timeout; deadline checks are best effort (DNS and slow HTTP
headers are not guaranteed to obey a hard total wall-clock budget).
Two configured endpoint hostnames and distinct pins are required, not
proof of actual independent administration. A fresh random challenge
binds a separately trusted observer's Ed25519 statement to exact issuer
receipt bytes, ledger/service ID and intended successor. Original v16.6
intent is reverified before network access. No self-authorized trust
advancement; the observer must obtain its readback independently.
On uncertain remote state fail closed, do not resubmit a write.
Unit tests use real Ed25519 and X.509 fixture bytes but mocked connections.
No live remote service or end-to-end TLS integration validated here.
GO-13 DRAFT/HOLD/DENY.
