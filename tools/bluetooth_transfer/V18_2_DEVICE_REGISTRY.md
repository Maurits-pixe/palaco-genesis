# Bluetooth v18.2 — durable device trust and session consumption

A separate SQLite reference registry chains admission, irreversible key
revocation and consumed-session events with two Ed25519 governor signatures.
External head/count pins are required. Admission is governor testimony,
not hardware enrollment. Session registration reruns actual v18.1 receiver
confirmation and signed header binding under the registry writer lock.
Both devices must be admitted; transcript, header and offer cannot be
consumed twice. Replay verifies signed event history and nonce uniqueness.
Read-only registration check requires the current supplied pin and active
device identities. No session secret is stored; historical records are
signed testimony, not a fresh HMAC replay. The returned context contains
a transient secret and must not be logged. Old v18.0/v18.1 APIs remain
available; this is opt-in, not global enforcement or atomic transfer gating.
Independent anchor custody, restart secret recovery, historical role
separation, hardware attestation and external revocation distribution
are not implemented. Empty registry requires independently trusted policy.
Also fixes the v18.0 bool-index test helper's duplicate keyword error;
the negative test now invokes the actual transfer API.
GO-13 DRAFT/HOLD/DENY; no release or deployment.
