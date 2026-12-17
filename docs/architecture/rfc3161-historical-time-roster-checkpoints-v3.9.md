# PALACO INDUSTRIE v3.9 — Independent Historical Time-Roster Checkpoint Witnesses

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_historical_time_roster_checkpoints.py` adds a
read-only, independently witnessed checkpoint over an exact governed
v3.8 time-witness roster transition. Before any checkpoint signature
is accepted, the verifier repeats the complete v3.8 historical roster
validation, including the v2.1 Ed25519 governance-signed one-step
trust-register transition; v3.7 signed TSA time-window witnesses;
v3.6 TSA policy/genTime review; and earlier restricted TSA CMS,
OCSP, CRL, historical publication, witness and registry evidence.

The canonical, v3.9 domain-separated SHA-256 checkpoint binds the
**previous checkpoint digest**, historical and successor register
SHA-256 digests and revision numbers, exact time-window statement
digest, time anchor, v3.8 roster binding digest, and independent
fingerprints of the exact governance-signature and roster-binding-
signature arrays. A matching expected checkpoint digest must be
authenticated by independently controlled, rollback-resistant
custody, not merely recomputed from submitted evidence.

At least two independent Ed25519 checkpoint witnesses from separate
organizations must sign the exact checkpoint statement. A new
security boundary rejects use of any historical time-witness key or
governance-signing key as a checkpoint signer. The strict profile
also rejects organizational overlap with historical time-witness
organizations and governance organizations. Missing or revoked
checkpoint witnesses, duplicate identities/keys, forged signatures
and colluding organizations fail closed.

`inspect_historical_time_roster_checkpoint_fork` independently
reverifies two complete checkpoint packages. Two valid, separately
signed **different successor register digests** sharing the same
historical predecessor register digest/revision, previous checkpoint
digest and successor revision are quarantined as evidence of a
governed historical trust fork. Identical successor registers are
not called a fork solely because signatures/checkpoints differ.
Unrelated predecessors are not conflated.

## Explicit limitations

A signed checkpoint is evidence that specified keys signed a
statement. It does not by itself prove full historical publication,
completeness of omitted register revisions, genuine signing time,
objective UTC, organizational independence in practice, or worldwide
non-equivocation. The previous checkpoint SHA-256 must be authenticated
outside this local verifier. The module checks **one transition at a
time**; end-to-end checkpoint-chain custody across many revisions
requires further engineering and audit.

A later witness revocation does not automatically erase historical
permissions, but the original signing time remains unproved. An
authenticated successor roster is not automatically an authority
promotion. Every outcome preserves
`rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_historical_time_roster_checkpoints.py -v`

Nine cases cover successful two-organization historical checkpoint
quorum with HOLD, incorrect external checkpoint or predecessor pin,
invalid or revoked quorum, duplicate identities/key reuse, forbidden
governance/time-witness key reuse, organizational collusion/overlap,
forged signatures or revoked governors, two independently valid
conflicting successor registers, and same-successor/different-
predecessor non-fork cases. The dedicated workflow includes all
v1.7–v3.9 security suites.
