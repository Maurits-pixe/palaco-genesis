# PALACO INDUSTRIE v5.4 — Independent Incident Ledger Replication & Historical Recovery Continuity

**GO-13: DRAFT / HOLD / DENY.** No merge, deployment, release, root promotion, issuance, trusted-time authorization, automated recovery or quarantine clearance.

## Implementation

`tools/rfc3161_incident_replica_recovery_continuity.py` introduces two independent read-only verifiers above the existing durable v5.3 SQLite incident ledger.

**Signed snapshot replication claims:** `verify_independent_incident_replica_receipts` requires a fully rescanned, hash-consistent v5.3 incident ledger and an **independently authenticated terminal entry digest and exact entry count**. An ordered, canonical snapshot of every incident and its predecessor hash is committed by an independently supplied, domain-separated SHA-256 pin. At least two Ed25519 replica custodians, with distinct public keys and organization affiliations, must sign the exact ledger terminal digest, entry count, snapshot digest, last incident report digest and external challenge nonce. The verifier rejects old database snapshots, omitted incident rows, substituted bodies or terminal hashes, forged signatures, repeated keys/organizations, revoked archive identities and nonce replay.

These are **replica custody claims**, not proof of actual off-host storage, independent administration or remote retrieval. No automatic network transmission or independent storage replica is provisioned. The caller must separately authenticate replica public keys, affiliation, revocations and the externally anchored ledger/snapshot digest. The claims do not replace a real replicated evidence archive.

**Recovery continuity:** `verify_historical_recovery_continuity` reviews 2–16 separate v5.3 recovery attestations against the **same externally anchored immutable incident ledger head**. Every recovery attestation and candidate v5.2 archive-custody history is independently reverified. A canonical v5.4 chain record commits to exact ordinal, previous recovery record digest, ledger head and incident count, underlying recovery attestation SHA-256, recovery checkpoint digest, candidate terminal publication hash and candidate publication count. Two independently registered Ed25519 review signers from different organizations must sign each record. Missing or reordered records, forged or revoked signers, noncanonical data, mismatched terminal pin, stale ledger head and decreasing candidate publication counts fail closed.

A **nondecreasing publication count is only a weak progress condition**, not proof that the later recovery candidate extends the earlier one. Independent publication-hash ancestry and monotone global checkpoint discovery remain open for further work. Additionally, the validator independently checks each v5.3 recovery statement but is not a trusted external clock or a quorum-membership governance service.

## Security scope and limitations

The v5.4 module does **not** make a physical copy of an incident ledger, deploy an external storage archive, write a recovery clearance or change any signing or trust-root policy. All existing SQLite risks apply: a privileged database administrator can replace the whole file, and rollback protection depends on independently retained external head pins and faithful replication. The synthetic regression suite cannot establish operational custody, authentic historic UTC, RFC 3161 completion or globally complete publication history.

All positive/negative outcomes preserve `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false`, `release_gate: HOLD`, `state: quarantined`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_incident_replica_recovery_continuity.py -v`

Nine tests cover dual-signed exact incident snapshots, omitted/rolled-back incident heads, manipulated snapshot or nonce, forged or colluding replica identities, two consecutive signed recovery statements remaining HOLD, missing/reordered recovery evidence, terminal/ledger-anchor rollback, forged/revoked/colluding recovery signers, and substituted or noncanonical recovery evidence.

The dedicated GitHub Actions workflow runs all v1.7–v5.4 security suites. Test fixtures use synthetic signers and local temporary SQLite files.
