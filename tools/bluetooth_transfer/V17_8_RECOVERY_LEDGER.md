# Bluetooth v17.8 — durable recovery ledger

A separate SQLite reference ledger retains v17.7 attestations and linked
checkpoints signed by two distinct trusted ledger witnesses. Every append
and read revalidates the original attestation using caller-retained original
snapshots, then verifies prior quarantine, vault and publication prefixes.
A new entry must advance the publication generation or archive coverage
without rollback; nonce reuse and same-state re-attestation are rejected.
Checkpoints bind the exact recovery attestation and preceding ledger head.
BEGIN IMMEDIATE serializes append; pre/post replay and rollback are required.
Witnesses are separate from known historical local governors and evidence roles.
Caller must retain original source snapshots and independent head/count pins;
this ledger does not itself preserve all original snapshots or publish pins.
Separate snapshot reads do not constitute global atomicity or real-world
independence. No release API, external service, or trust advancement.
GO-13 DRAFT/HOLD/DENY; quarantine always true.
