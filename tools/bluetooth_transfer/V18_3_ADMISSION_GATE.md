# Bluetooth v18.3 — integrated admission gate

Migration changes the exact v18.2 SQLite schema atomically. Legacy v18.2
public APIs reject the migrated database. Old consumed sessions are not
reserved. A new domain-separated RESERVE_SESSION event uses two governor
signatures and consumes the verified v18.1 exchange and exact header.
Device admission/revocation, reservation, segment writes and final receipt
share one SQLite database and writer lock. Every transfer operation checks
the independently supplied device ledger pin and active device identities.
Revocation and writes are serialized; a segment committed before revocation
remains historical evidence. No new writes after revocation at current pin.
Only ciphertext is stored; no secret persistence. Finalization repeats v17.9
verification. Read-only receipt inspection currently also requires active keys;
historical receipt inspection after revocation is not provided.
Global 320 MiB database capacity, 1024 device events. Partial segment deletion
and database rollback require further independent progress anchors. Migration
does not itself add a signed anchor or prevent restoration of old copies;
external policy must enforce the new route. Standalone v18.0/v18.1 stores
remain available; no OS-level isolation or global API disable.
No BLE driver, external pin custody, production release or authorization.
GO-13 DRAFT/HOLD/DENY.
