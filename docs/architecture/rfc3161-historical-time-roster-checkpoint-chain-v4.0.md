# PALACO INDUSTRIE v4.0 — Historical Time-Roster Checkpoint Chain Continuity

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_historical_time_roster_checkpoint_chain.py` introduces a
read-only verifier for **2–32 complete, consecutively linked v3.9 historical
time-roster checkpoints**.

Each checkpoint is individually revalidated with v3.9 cryptographic
checkpoint signatures from two distinct archive organizations. This
recursively verifies the v3.8 historically governed time-witness
registry succession, v3.7 independently signed TSA policy window,
v3.6 TSA policy/genTime, and underlying signed timestamp, historical
publication and OCSP/CRL checks.

The verifier enforces:
- An independently authenticated genesis roster SHA-256, initial
  predecessor checkpoint SHA-256 and terminal checkpoint SHA-256.
- Exact checkpoint predecessor-hash linkage, with every checkpoint
  pin and signed checkpoint statement rechecked.
- Exact historical roster-to-previous-successor digest continuity,
  equal prior and next registry bytes, and contiguous governance
  revisions; no missing or rolled-back intermediate revision.
- A stable governor/witness archive trust policy across the inspected
  sequence; changes require a separate independently authorized
  key-rotation policy, not silent substitution.
- Monotonic checkpoint-witness revocations; previously revoked
  witnesses cannot silently become valid again.

`inspect_historical_time_roster_chain_fork` verifies two complete,
independently pinned chains, then compares their common historical
prefix. Two valid competing successor roster hashes at the same
historical revision and predecessor are quarantined. A simple
extension of a verified prefix, or different checkpoint signatures
for identical roster successors, is not automatically considered a fork.

## Explicit limitations

A **complete submitted chain is not necessarily a globally complete
history**. An adversary can omit evidence before a genesis anchor,
withhold a later head, or compromise external authenticated pins.
External archive custody and independent transparency sources remain
essential. A witness's Ed25519 signature does not establish trusted
UTC or its creation time, nor prove it predates key revocation.

The chosen v4.0 policy requires stable archive/governor rosters; it
is intentionally conservative and rejects otherwise legitimate
unaccompanied key rotation. Time/PKI parsing remains the restricted
prior v2.6–v3.9 profile, not full RFC 3161 or RFC 5280 compliance.

Every result preserves `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.
Only read-only forensic evaluation is authorized.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_historical_time_roster_checkpoint_chain.py -v`

Nine new regressions test **two actual consecutive v3.9 checkpoint
transitions** with fresh historical time witness revocation and
key-addition fixtures; missing/duplicated checkpoints, forged hash
links or genesis, terminal rollback, mismatched historical roster,
corrupted checkpoint signatures, unapproved checkpoint-witness
rollover, two valid conflicting chain heads, and same-history
non-fork. The specialized GitHub Actions workflow runs the full
v1.7–v4.0 security suite.
