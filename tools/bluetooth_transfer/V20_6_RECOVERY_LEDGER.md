# Bluetooth v20.6 — durable recovery assessment ledger

A fixed independent reviewer quorum signs evidence-only assessments and
chained ledger records for one independently pinned quarantined v20.5 vault.
Full archived vault replay precedes every operation. Exact proposal bytes
(up to 64 KiB), nonce and signed assessment are retained; repeated proposal
digests or nonces are rejected within the ledger. Local inserts and replay
commit atomically. No proposal semantics or recovery action are approved.

A second fixed, disjoint publisher quorum signs chained receipts in a
separate SQLite journal. Publication checks the entire pinned local history,
publishes the next matching entry only, and retains exact signed records
and proposals. Reconciliation detects conflicting histories or publication
ahead. External-only replay needs the trusted vault but not the local
assessment ledger or original source stores. Independent pins must be
retained and supplied; they are not advanced automatically.

256 records and 32 MiB per database. Full replay is intentionally bounded
but expensive; independent key custody and performance remain unproven.
No reviewer or publisher succession, lost-receipt recovery, global replay
protection across copied databases, durable fork incident archive, or
mandatory integration with the runtime gate yet. Separate transactions
do not establish distributed atomicity. Proposals are stored unencrypted.
No authority to repair a compromised quorum or lift quarantine.
v20.5.1 repairs a duplicate test parameter; production checks unchanged.
GO-13 seven external conditions OPEN. DRAFT/HOLD/DENY. No merge or deployment.
