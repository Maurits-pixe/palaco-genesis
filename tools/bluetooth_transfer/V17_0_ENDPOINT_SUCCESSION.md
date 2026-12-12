# Bluetooth v17.0 — endpoint trust succession

A separately pinned genesis binds the service ID, both endpoint identities
and two fixed Ed25519 governor keys. Every signed transition binds the exact
prior digest, generation, role, old/new TLS pins and unique nonce. Replay
requires independently retained genesis, exact head and generation. Old
certificate pins and replaced SPKI pins cannot recur in any role. Certificate
renewal with unchanged SPKI is allowed; host/port migration is not.
The opt-in readback gate derives endpoint configuration only from verified
history, never from a network response. Existing v16.9 API is unchanged.
This is a read-only in-memory reference, not a durable external registry or
proof of actual certificate ownership, independent governance, or freshness.
Caller must retain high-water pins outside the history; key revocation is
permanent only relative to the independently pinned history. Governor
rotation and actual certificate possession evidence are separate work.
GO-13 DRAFT/HOLD/DENY. No merge or deployment.
