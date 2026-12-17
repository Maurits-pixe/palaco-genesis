# PALACO INDUSTRIE v5.2 — Independent Cross-Archive Publication Custody & Checkpoint Freshness

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_egress_publication_custody_freshness.py` introduces a read-only signed archive custody and bounded freshness verifier above the full v5.1 publication-history checkpoint. The underlying v5.1 checkpoint and every v5.0/v4.9 witness transition, v4.8 historical egress checkpoint, and all governed egress trust transitions are **reverified** before evaluating any purported archive custody confirmations.

At least two independent Ed25519 archive custodians, with distinct independently authenticated keys and organizations, must sign **separate canonical JSON claims** binding archive ID, exact v5.1 publication checkpoint SHA-256, terminal publication SHA-256, terminal witness-roster SHA-256, terminal network-policy SHA-256, exact publication count, externally authenticated challenge nonce and a purported observation time. No custodian may reuse the key or organization of an existing checkpoint witness, historical witness-roster member or publication signer.

The full archive custody signer roster (signing key, organization, revocation list) is bound by an **independently supplied domain-separated SHA-256 trust-policy pin**. Revoked or unknown custodians, missing archive confirmations, duplicate keys or affiliations, forged signatures, malformed/noncanonical evidence, mismatched checkpoint digests, nonce replay and unverified historical publications fail closed.

A claimed archive observation must fall between a separately authenticated evaluator clock and 3,600 seconds before it. This is a bounded **archive-signed freshness claim**, **not** a trusted time statement: the module does not independently verify UTC correctness or when an archive first possessed any byte sequence.

`inspect_cross_archive_custody_conflict` separately authenticates two complete signed custody packages. Valid conflicting policy histories with a common genesis are quarantined using the prior v5.1/v5.0 signed-fork comparators. A genuine competing witness-roster succession receives a different witness-conflict verdict and cannot be reported as a proven network-policy fork. Identical terminal publications and unrelated genesi are not treated as split views.

For demonstrated valid conflicts, the module constructs a deterministic canonical forensic report containing shared origin and both checkpoint/publication digests, with a domain-separated SHA-256 evidence identifier. **No persistent database or ledger write is performed**; `incident_persisted: false` is explicit. Durable local or distributed incident custody, historical preservation and remote verification require additional infrastructure.

## Scope and trust boundaries

This verifier is **offline/read-only**. Unit tests use synthetic Ed25519 keys, archive affiliations, claim timestamps and evidence; there are no live archival custody requests, externally connected trust roots, operational time attestations, or evidence that all archiving organizations were queried.

The nonce and evaluation time must come from an authenticated independent source. Archive signing keys, entity affiliations, revocations and SHA-256 trust-root pins must also be externally established. The verifier cannot prove actual storage, real-world organizational independence, publication completeness, actual UTC observation, RFC 3161 completion or globally consistent history.

Every result preserves `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false` and `release_gate: HOLD`. No network policy, signing key, root or publication is authorized or promoted.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_egress_publication_custody_freshness.py -v`

Nine new tests exercise dual independent archive custody claims and HOLD; stale/future/boolean times; mismatched nonce and tampered checkpoint; forged, noncanonical and incorrectly pinned custody evidence; revoked, duplicated or colluding archive signers; cross-role signer identity reuse; missing or misidentified archive claims; two separately custodied and validated policy forks with deterministic unpersisted evidence; and separately custodied competing witness successions with no false policy fork on identical histories.

The dedicated GitHub Actions workflow runs all v1.7–v5.2 security suites.
