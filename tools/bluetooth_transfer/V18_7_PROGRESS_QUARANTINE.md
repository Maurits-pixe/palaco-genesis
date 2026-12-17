# Bluetooth v18.7 — durable progress quarantine archive

A separate SQLite archive preserves both original local and publication
snapshots, the independently supplied anchors, exact conflict classification,
common prefix and two-auditor signed incident records. Each read and append
replays the archived sources; duplicate semantic incident, nonce reuse,
deleted records, altered snapshots and stale independent head/count fail.
Snapshots are bounded to 64 MiB each, with a 256 MiB global archive and
128-record ceiling. Backup checks a 15-second progress deadline; this is
not an OS-level hard timeout. Oversized evidence fails closed, not truncated.
Recovery assessment requires matching current histories extending every
archived publication receipt and local registry anchor, with no count
rollback. It is read-only and never removes quarantine. Historical local
forks remain archived. A signed independent recovery attestation and
durable external archive anchor publication are future work.
The snapshots are separate backups, not a simultaneous distributed snapshot.
Publication evidence for missing local events is signed testimony rather
than full replay of those missing events. Auditors are distinct from
governors, progress witnesses, publishers and known historical local devices;
full evidence-role separation is not established. No WORM guarantee,
external custody, mandatory integration with older APIs, or BLE deployment.
Independent archive head/count custody is required. GO-13 HOLD/DENY.
