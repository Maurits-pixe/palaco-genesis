# Bluetooth v18.1 — authenticated offline device exchange

Two independently trusted distinct Ed25519 device identities authenticate
fresh X25519 ephemeral keys, challenges, role identities and the intended
bundle/ledger/trust context. HKDF-SHA256 derives three separate keys:
transfer secret, receiver confirmation and sender confirmation. HMAC
confirmation and signed transcript binding reject role, key, context and
message substitution. Low-order X25519 keys are rejected by the backend.
A sender-signed binding links the session transcript to the independently
pinned v18.0 header. The new receiver API validates this on every operation.
The existing v18.0 standalone pre-shared-secret API is unchanged; the new
gate is opt-in. Device identity keys are supplied by independent policy,
not enrolled or authenticated by Bluetooth hardware. Session state is
in-memory, not an unforgeable capability; callers must retain the correct
ephemeral state and discard it after use. No durable replay cache, key
revocation, secure key erasure, restart recovery of session secrets,
device attestation, physical BLE integration or formal protocol audit.
Fresh ephemerals prevent replay across fresh sessions, not replay of a
complete retained session. Device roles are separate from initial evidence
roles; historical device-role exclusion is not established.
GO-13 DRAFT/HOLD/DENY; no release or deployment.
