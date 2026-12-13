# Bluetooth v18.5 — mandatory anchored writes

Signed upgrade from the v18.4 migration proof to an exact integrated schema.
Nonempty legacy transfer stores are denied, without deletion or implicit
attestation. Existing reserved sessions and device history are preserved.
The same SQLite transaction stores each ciphertext or completion and its
two-witness signed delta checkpoint. Global sequence and predecessor bind
the migration pin, registry anchor, transcript, header, index and payload.
Every write replays the full independently pinned progress chain and device
history; actual ciphertext/receipt rows must match exactly. Historical
reservation and revocation positions are checked. Duplicates are idempotent.
Device mutations and fresh reservations use the same anchored store and lock.
Old public APIs reject the new schema. Read-only session progress authenticates
ciphertext; completed sessions replay the original bundle even after revocation.
Historical unrelated payloads are hash-checked signed testimony, not decrypted.
No independent external publication or physical protection against old copies.
Caller must retain current migration, registry and progress pins separately;
a crash after commit before external pin advancement needs reconciliation.
No global disabling of standalone older APIs. Full replay is deliberately
conservative and potentially quadratic; no large-scale performance claim.
Global 320 MiB store, 66,560 progress records; capacity fails closed.
GO-13 DRAFT/HOLD/DENY. No release or BLE driver.
