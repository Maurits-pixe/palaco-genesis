# Bluetooth v16.5 — durable comparison evidence ledger

GO-13 DRAFT / HOLD / DENY. Separate SQLite register, no active migration.
Every event binds a v16.4 proof, sequence, predecessor and nonce with two
Ed25519 archivist signatures. Direct source recipients, source archivists
and comparison auditors cannot reuse their keys as ledger archivists.
Append takes externally retained prior head, count and event SHA-256 pin.
BEGIN IMMEDIATE serializes local writers; uniqueness covers signed event,
proof, nonce and unordered semantic (history head, count) pairs, including
rewrapped/reversed archive pairs. Identical ZIPs cannot be enrolled as
two received archives. Inspection opens SQLite read-only and replays all
original proofs; unexpected schema objects are denied. A local append
returns a candidate anchor, never advances an external anchor.
The caller supplies independently protected pins and source evidence.
No physical custody, organizational independence, OS path-race protection,
external CAS or global consensus is established. Use a private local
directory. CI results must be checked against the exact commit.
