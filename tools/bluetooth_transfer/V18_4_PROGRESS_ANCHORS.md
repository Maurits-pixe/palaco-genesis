# Bluetooth v18.4 — independent transfer progress anchors

The new migration route signs the actual v18.2 to v18.3 schema transition
under the same SQLite writer transaction, then returns a proof requiring
independent custody. Verification replays the current registry and checks
the historical migration prefix and exact integrated schema.
Two separately trusted witness keys sign a checkpoint binding the session,
header, registry anchor, previous checkpoint, canonical sorted ciphertext
digest manifest and completion receipt digest. Successors must preserve
all previously anchored segments and receipts and advance state.
Read-only historical receipt verification can survive device revocation:
the independently pinned checkpoint must attest completion while active;
the full encrypted bundle and recipient receipt are verified again.
No new checkpoint signing after revocation. No release or write access.
This is observational, not a mandatory write gate: v18.3 APIs remain intact.
Independent custody of the latest proof/checkpoint/manifest and registry
pins is required; passing a stale independent anchor cannot establish
freshness. Unanchored deletions are not detected. No persistent checkpoint
journal, external publication, cross-machine coordination or BLE hardware.
GO-13 DRAFT/HOLD/DENY.
