# Bluetooth v17.4 — mixed checkpoint publication reference

A separate SQLite reference store retains signed checkpoints and dual
Ed25519 publication receipts, bound to the exact frozen bridge, publication
identity, checkpoint succession and preceding receipt digest. The writer
requires independently supplied previous receipt/generation pins, and verifies
the entire local committed history against the publication prefix before
one atomic append. The local read transaction remains open until the
publication transaction commits. Direct writes outside this protocol and
cross-database atomicity are not guaranteed. Reconciliation is read-only
and compares separately pinned snapshots, reports pending publication or
quarantine on a conflict/ahead state, and returns the verified latest receipt.
No automatic repair, rollback, network publishing or authority activation.
External receipt history is signed testimony, not a replay of missing local
governance events. Role separation is checked against the local verified
history. Independent pin custody, external operation and physical crash
durability are not established. GO-13 DRAFT/HOLD/DENY.
