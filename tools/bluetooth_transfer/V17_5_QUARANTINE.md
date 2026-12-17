# Bluetooth v17.5 — append-only quarantine testimony

Two separately pinned auditor keys sign exact v17.4 reconciliation evidence:
local/external head and checkpoint pins, receipt pin, generations and shared
prefix, classification, local historical governor identities and prior record.
The v17.4 result exposes those details from its existing verified snapshots.
A separate SQLite registry replays its complete signed record chain before
and after atomic insertion. Duplicate evidence and nonces are rejected.
A matching later checkpoint does not clear a prior incident. No release API.
Independent head/count custody is mandatory; the local store does not publish
its own trust anchor. Historical inspection verifies testimony, not the original
source snapshots; preserve those separately. Separation from historical local
governors is checked; external governors on a conflicting fork are not known.
No automatic remediation, physical isolation, remote custody or deployment.
GO-13 DRAFT/HOLD/DENY.
