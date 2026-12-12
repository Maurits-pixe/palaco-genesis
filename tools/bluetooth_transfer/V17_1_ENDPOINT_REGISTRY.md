# Bluetooth v17.1 — durable endpoint trust registry

Separate SQLite store for exact v17.0 signed transitions. Retired pins are
reconstructed from durable history, not a mutable independent cache.
Two separate Ed25519 checkpoint witnesses sign the exact genesis, head
and generation after full replay. Append requires prior and candidate
checkpoint pins; BEGIN IMMEDIATE serializes writers, and full replay
before and after insertion denies conflicts. A failure before commit
rolls back; read-only inspection never updates external custody.
The opt-in transport gate derives endpoints from the verified store.
Caller must independently retain the current checkpoint pin and trusted
genesis/rosters. A candidate checkpoint is not a publication receipt.
No governor rotation, remote custody, cross-store atomicity, OS path-race
guarantee, or live transport deployment. Fixed governor roster inherited
from v17.0; governor succession is a separate protocol extension.
GO-13 DRAFT/HOLD/DENY.
