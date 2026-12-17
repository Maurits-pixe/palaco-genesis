# PALACO INDUSTRIE v3.1 — Independent Revocation History Checkpoints

**Governance:** DRAFT / GO-13 HOLD / authorization DENY.

## Implemented

`tools/rfc3161_revocation_history_checkpoints.py` adds a read-only
`verify_revocation_history_checkpoints` gate over **2–64 supplied**
historical CRL/OCSP snapshots. Every adjacent pair is reverified by
the full v3.0 historical revocation succession verifier. This includes
the v2.9 issuer-signed OCSP status, the v2.8 CA-signed CRL and direct TSA
certificate, and the v2.7 CMS signature. All transition hashes are
required as caller-authenticated values.

Unlike v3.0's monotonic-number check, v3.1 demands **exactly consecutive
CRLNumber values**, rejecting gaps, duplicate snapshots and rollback.
Each snapshot contributes an SHA-256, domain-separated checkpoint digest
committing to an exact sequence index, previous checkpoint digest,
the transition anchor, root, TSA, CRL, CRL number, OCSP, timestamp token,
document imprint and evaluation time. Both genesis and terminal checkpoint
hashes MUST be authenticated independently from the submitted evidence.

`inspect_revocation_split_view` verifies two complete supplied chains,
checks the same anchored genesis, and quarantines conflicting terminal
checkpoint hashes. This catches split views **only when competing
independently authenticated evidence is actually provided**.

Malformed inputs, omitted intermediate CRL-number revisions, rewritten
intermediate evidence, altered transition anchors and forged or rolled
back terminal heads fail closed. No checks mutate any registry or trust
root.

## Security limitations

The verifier does not discover undisclosed CRLs, detect every missing
global publication, prove a certificate authority uses uninterrupted
CRL numbers, establish worldwide revocation completeness, prevent
equivocation without multiple external witnesses, or attest UTC.
An externally authenticated genesis and terminal hash are necessary
but insufficient for global transparency. They must be from trusted,
rollback-resistant custody; hashes computed by an attacker from their
own evidence offer no authenticity.

The gate supports only the strict direct-root TSA + root-signed CRL
and directly CA-signed OCSP profiles of earlier phases. All results
keep `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.
A valid locally pinned historical chain is not final authority.

## Tests

`python3 -m unittest discover -s tests -p test_rfc3161_revocation_history_checkpoints.py -v`

Nine new regressions test a three-snapshot accepted history without
authorization, omitted/duplicate revisions, altered transition pin,
bad genesis/terminal anchors, corrupted intermediate revocations,
two valid conflicting anchored histories, and malformed/nonconflicting
split-view evidence. The dedicated GitHub Actions workflow runs all
v1.7–v3.1 security regressions.
