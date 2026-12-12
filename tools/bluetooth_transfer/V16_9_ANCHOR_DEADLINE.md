# Bluetooth v16.9 — actual loopback TLS and supervised deadline

A dedicated child process performs the two v16.8 pinned HTTPS GETs under
one transport budget. Parent rejects late replies and terminates the worker
on timeout via subprocess.run; no automatic retry and no mutation.
DNS, TLS and HTTP operate inside the worker. Process creation and OS cleanup
are not hard real-time bounded. Historical evidence replay is outside the
transport deadline. The worker uses the independently configured system CA
trust (including SSL_CERT_FILE) and exact leaf and SPKI pins.
Real loopback TLS tests create an ephemeral CA and two distinct server keys;
a signed issuer receipt and fresh signed observer challenge are verified.
No production endpoint, remote CAS server, or external organizational
independence is established. Certificate/key succession remains separate.
GO-13 DRAFT/HOLD/DENY.
