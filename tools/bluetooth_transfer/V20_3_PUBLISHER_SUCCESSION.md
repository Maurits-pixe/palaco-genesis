# Bluetooth v20.3 — dual succession and offline emergency stop

Separate publisher lineage uses dual outgoing and dual incoming Ed25519
signatures, fixed genesis, exact previous pin, migration and witness-lineage
context. Each publisher transition binds the observed witness prefix and
stop receipt. A nonzero bound receipt cannot disappear or change in later
transitions. Historical stop verification uses both original quorums.
Publisher and witness keys cannot overlap across either historical lineage.
Witness rotation retains the v20.2 signed format and genesis policy; the
new dual-roster route enforces cross-lineage separation before rotation.
Both rotations require a verified local state and no unpublished local stop.

Offline stop needs exact independently retained witness/publisher tips,
local event/migration/runtime pins and the current witness quorum. It does
not open the publication or incident databases. It freezes the exact local
store; it cannot establish remote stop absence or current external freshness.
The new dispatcher checks both lineages and the stop journal before writes.
Two stores, each capped at 128 transitions and 4 MiB. No unfreeze.
Legacy public APIs can bypass these checks; no distributed atomicity,
network service, compromised-quorum recovery or actual key custody.
Historical witness transitions do not themselves bind publisher tips;
old v20.2 transitions are accepted only if cross-lineage roles stay disjoint.
External freshness and independent pin custody remain necessary.
Baseline v20.2: 76/76 Bluetooth jobs, 4/4 workflows, 16/16 targeted tests.
v20.3 tests pending. All seven GO-13 external conditions OPEN. HOLD/DENY.
