# PALACO INDUSTRIE v5.3 — Durable Cross-Archive Incident Evidence & Independent Recovery Attestation

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_durable_archive_incident_recovery.py` introduces a **local durable SQLite incident ledger** for conflicts independently verified by the complete v5.2 archive-custody and v5.1 historical-publication checkpoint chain. Only a v5.2 result that provides a cryptographically verified conflict report is eligible for recording. Identical histories, malformed inputs and unverified forks are denied before insert.

The ledger uses an `IMMEDIATE` transaction, SQLite WAL, `synchronous=FULL`, transaction-level serialized append, strict per-entry sequence numbers, a caller-supplied **independently authenticated previous head SHA-256 and next sequence**, an exact canonical incident report, and domain-separated SHA-256 chaining. Two SQLite triggers reject SQL UPDATE or DELETE on existing incident entries. `verify_durable_incident_ledger` scans every row and validates the complete entry hash chain, exact incident report hash, contiguous sequence and an externally pinned terminal head and count. Repeated append with a stale head and readback after newer inserts fail closed.

The incident record is **quarantined** even when it is committed. A caller may independently retain the new terminal head. **Without out-of-band preservation of that head, a copied/rolled-back SQLite database cannot prove its own freshness.** A database administrator able to drop triggers or replace the entire file can tamper with the local store; the external head pin, independent replication and filesystem backups are essential for a production durability/security guarantee. This is a local persistent prototype, not an immutable third-party archive or deployment-ready distributed custody system.

`verify_independent_incident_recovery` rechecks the full pinned incident ledger and its terminal entry, then independently verifies a fresh v5.2 custody package for a candidate checkpoint associated with one of the recorded conflict heads. A bounded, canonical recovery statement commits to the incident ledger entry and report digests, exact entry sequence, recovery checkpoint digest, candidate terminal publication, publication count and independently supplied recovery challenge nonce. The exact statement must match an independent SHA-256 pin and be Ed25519 signed by two non-revoked independently authenticated recovery signers in distinct organizations, separate from the candidate's archive-custody signers and checkpoint-audit witnesses.

A valid recovery statement records **review of a candidate**, not resolution of the original cross-archive conflict, authorization of a signing key, root or publication, or permission to roll back to an old head. Every result returns **`authorization_granted: false`, `release_gate: HOLD`, `state: quarantined`, `rfc3161_validated: false`, `historical_signing_time_proven: false`**. The incident record remains immutable and no persistent recovery clearance or release decision is written.

## Limitations

This version is strictly **local SQLite durable storage**; it does not independently publish incidents to a remote custodian, provide a filesystem security sandbox or prove globally complete archival history. The supplied independent ledger pins and signing-key policies must be authenticated outside this module; the recovery signers' independence and historical signing time remain external claims. Unit tests use synthetic Ed25519 and SQLite temporary files. Actual archive network transport, separately administered custody replicas, multi-host transactional consistency and trusted UTC remain unverified.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_durable_archive_incident_recovery.py -v`

Nine cases cover durable append and pinned readback, concurrent-writer head CAS and duplicate replay, attempted SQL UPDATE/DELETE, refusal to store non-conflict/invalid evidence, linked second append with rejection of the old head, two independent recovery witnesses remaining HOLD, nonce and head-pin replay rejection, revoked/duplicate/colluding recovery signers, and forged signatures or cross-role key reuse.

The dedicated security GitHub Actions workflow runs all v1.7–v5.3 suites.
