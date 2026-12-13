# Bluetooth v19.2 — constitutional finality publication

A separate reference SQLite journal retains exact council checkpoints,
finality records and chained two-publisher receipts. The publisher quorum
is distinct from all prior constitutional roles and known historical device
identities. Each publication checks the six pinned source histories,
the local finality chain, and the exact published prefix. Current master
coverage is required. The next receipt is inserted and replayed atomically.
Lost receipts may be recovered read-only for a single expected successor
with compatible local evidence and a prior independently retained receipt pin.
Publication-ahead, incompatible prefixes and missing current master coverage
are classified without authorizing execution. External-only records are
signed testimony; source prefix replay is not possible for missing history.
No remote service, actual external anchor custody or distributed consensus
is provided. Source read snapshots are separate from the publication commit.
Older APIs remain available, conflict classifications are not durable
incidents, and performance optimization and physical BLE testing remain open.
4096 records and 256 MiB maximum. GO-13 DRAFT/HOLD/DENY.
